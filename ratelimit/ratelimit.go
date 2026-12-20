// Package ratelimit counts attempts in Postgres, so a limit holds however many
// copies of a service share the database: a second replica, a restart, a
// rolling deploy. An in-memory counter is reset by each of those and divided by
// the number of replicas.
//
// A limit is a sliding window over one (lane, key): "at most 5 failed passwords
// for this email from this address in 15 minutes". The lane names what is being
// limited (password, otp_send, register…), the key whom (an email, a phone, an
// address, a user id). Keys are stored hashed, never as written.
//
//	l, _ := ratelimit.New(db, "public.identity_rate_hits")
//	_ = l.Migrate(ctx)
//	go l.SweepEvery(ctx, time.Minute)
//
//	ticket, err := l.Take(ctx,
//		ratelimit.Limit{Lane: "password", Key: email + "|" + ip, Max: 5, Window: 15 * time.Minute},
//		ratelimit.Limit{Lane: "password_ip", Key: ip, Max: 40, Window: 15 * time.Minute},
//	)
//	var limited *ratelimit.LimitedError
//	if errors.As(err, &limited) { /* 429, Retry-After: limited.RetryAfter */ }
//	...
//	if passwordWasRight { ticket.Release(ctx) } // a success is not held against anyone
//
// Take records the attempt before the work is done, not after it failed. A
// check-then-record-on-failure scheme lets every request that arrives while
// the first is still being checked through the same open door, so twenty
// parallel guesses get twenty tries against a limit of five. Here the twenty
// queue on one lock and five get in; a success gives its slot back.
package ratelimit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Limit is one sliding window: at most Max hits for (Lane, Key) in Window. A
// limit with Max ≤ 0, no Window or an empty Key is skipped — a lane switched
// off, or a key the request does not have.
type Limit struct {
	Lane   string
	Key    string
	Max    int
	Window time.Duration
}

func (l Limit) active() bool { return l.Max > 0 && l.Window > 0 && l.Key != "" && l.Lane != "" }

// ErrLimited is what a refused Take wraps; errors.As gives the *LimitedError.
var ErrLimited = errors.New("rate limited")

// LimitedError says which lane refused, and when the attempt can be made again:
// the moment enough of that window's oldest hits have aged out.
type LimitedError struct {
	Lane       string
	RetryAfter time.Duration
}

func (e *LimitedError) Error() string {
	return fmt.Sprintf("rate limited (%s): try again in %s", e.Lane, e.RetryAfter)
}

func (e *LimitedError) Unwrap() error { return ErrLimited }

// Seconds is RetryAfter for a Retry-After header: whole seconds, at least 1.
func (e *LimitedError) Seconds() int {
	return int(math.Max(1, math.Ceil(e.RetryAfter.Seconds())))
}

// Limiter counts hits in one table.
type Limiter struct {
	db    *sql.DB
	table string
}

var tableName = regexp.MustCompile(`^[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)?$`)

// New returns a limiter keeping its hits in table ("schema.table" or "table"),
// which Migrate creates.
func New(db *sql.DB, table string) (*Limiter, error) {
	if db == nil {
		return nil, errors.New("ratelimit: no database")
	}
	if !tableName.MatchString(table) {
		return nil, fmt.Errorf("ratelimit: %q is not a plain table name", table)
	}
	return &Limiter{db: db, table: table}, nil
}

// Migrate creates the table and its indexes if they are not there.
func (l *Limiter) Migrate(ctx context.Context) error {
	idx := strings.ReplaceAll(l.table, ".", "_")
	if i := strings.LastIndex(l.table, "."); i >= 0 {
		idx = l.table[i+1:]
	}
	_, err := l.db.ExecContext(ctx, fmt.Sprintf(`
CREATE TABLE IF NOT EXISTS %[1]s (
	id         bigserial   PRIMARY KEY,
	lane       text        NOT NULL,
	key_hash   bytea       NOT NULL,
	at         timestamptz NOT NULL,
	expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS %[2]s_key_at  ON %[1]s (key_hash, at);
CREATE INDEX IF NOT EXISTS %[2]s_expires ON %[1]s (expires_at);`, l.table, idx))
	if err != nil {
		return fmt.Errorf("ratelimit: migrate %s: %w", l.table, err)
	}
	return nil
}

// keyHash is what is stored for (lane, key): the lane is part of it, so the
// same email in two lanes is two counters.
func keyHash(lane, key string) []byte {
	h := sha256.Sum256([]byte(lane + "\x00" + key))
	return h[:]
}

type bound struct {
	Limit
	hash []byte
}

func prepare(limits []Limit) []bound {
	bs := make([]bound, 0, len(limits))
	for _, l := range limits {
		if l.active() {
			bs = append(bs, bound{Limit: l, hash: keyHash(l.Lane, l.Key)})
		}
	}
	// Locks are taken in one order everywhere, so two requests sharing two
	// keys cannot each hold the one the other is waiting for.
	sort.Slice(bs, func(i, j int) bool { return string(bs[i].hash) < string(bs[j].hash) })
	return bs
}

// Ticket is the hits one Take recorded.
type Ticket struct {
	l   *Limiter
	ids []int64
}

// Release forgets the hits this Take recorded: the attempt succeeded and is not
// to be counted. Safe on a nil Ticket and more than once.
func (t *Ticket) Release(ctx context.Context) error {
	if t == nil || len(t.ids) == 0 {
		return nil
	}
	ids := t.ids
	t.ids = nil
	return t.l.deleteIDs(ctx, ids)
}

func (l *Limiter) deleteIDs(ctx context.Context, ids []int64) error {
	ph := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		ph[i] = fmt.Sprintf("$%d", i+1)
		args[i] = id
	}
	_, err := l.db.ExecContext(ctx, `DELETE FROM `+l.table+` WHERE id IN (`+strings.Join(ph, ",")+`)`, args...)
	return err
}

// Take records one hit on every limit if each has room, and refuses
// (*LimitedError, nothing recorded) if any is full — the one that is free last
// decides RetryAfter. Any other error is the database's: a caller guarding a
// login should refuse rather than let the attempt through uncounted.
func (l *Limiter) Take(ctx context.Context, limits ...Limit) (*Ticket, error) {
	bs := prepare(limits)
	t := &Ticket{l: l}
	if len(bs) == 0 {
		return t, nil
	}
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	for _, b := range bs {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockID(b.hash)); err != nil {
			return nil, err
		}
	}
	// The database's clock, read after the locks: every replica measures the
	// window on the same clock, and time spent waiting is not counted twice.
	var now time.Time
	if err := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return nil, err
	}
	if lim, err := l.full(ctx, tx, bs, now); err != nil || lim != nil {
		if err == nil {
			err = lim
		}
		return nil, err
	}
	for _, b := range bs {
		var id int64
		if err := tx.QueryRowContext(ctx,
			`INSERT INTO `+l.table+` (lane, key_hash, at, expires_at) VALUES ($1, $2, $3, $4) RETURNING id`,
			b.Lane, b.hash, now, now.Add(b.Window)).Scan(&id); err != nil {
			return nil, err
		}
		t.ids = append(t.ids, id)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return t, nil
}

// Peek reports whether Take would refuse, without recording anything: for
// showing "try again in…" before a form is even sent.
func (l *Limiter) Peek(ctx context.Context, limits ...Limit) error {
	bs := prepare(limits)
	if len(bs) == 0 {
		return nil
	}
	var now time.Time
	if err := l.db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	lim, err := l.full(ctx, l.db, bs, now)
	if err != nil {
		return err
	}
	if lim != nil {
		return lim
	}
	return nil
}

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// full returns the refusal for the limit that stays full longest, or nil.
//
// A limit is full when Max hits fall inside the window; it frees up when the
// oldest of the newest Max of them ages out.
func (l *Limiter) full(ctx context.Context, q querier, bs []bound, now time.Time) (*LimitedError, error) {
	var worst *LimitedError
	for _, b := range bs {
		var at sql.NullTime
		err := q.QueryRowContext(ctx,
			`SELECT at FROM `+l.table+` WHERE key_hash = $1 AND at > $2 ORDER BY at DESC OFFSET $3 LIMIT 1`,
			b.hash, now.Add(-b.Window), b.Max-1).Scan(&at)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		wait := at.Time.Add(b.Window).Sub(now)
		if wait <= 0 {
			continue
		}
		if worst == nil || wait > worst.RetryAfter {
			worst = &LimitedError{Lane: b.Lane, RetryAfter: wait}
		}
	}
	return worst, nil
}

// Reset clears every hit for (lane, key): the owner proved who they are, and
// what was held against them goes.
func (l *Limiter) Reset(ctx context.Context, lane, key string) error {
	_, err := l.db.ExecContext(ctx, `DELETE FROM `+l.table+` WHERE key_hash = $1`, keyHash(lane, key))
	return err
}

// Sweep deletes hits whose window has passed, a batch at a time, and returns
// how many went. Nothing depends on it for correctness — an old hit is outside
// every window — it only keeps the table small.
func (l *Limiter) Sweep(ctx context.Context) (int64, error) {
	var total int64
	for {
		res, err := l.db.ExecContext(ctx, `DELETE FROM `+l.table+` WHERE id IN (
			SELECT id FROM `+l.table+` WHERE expires_at < clock_timestamp() LIMIT 5000)`)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
		if n < 5000 {
			return total, nil
		}
	}
}

// SweepEvery runs Sweep on a timer until ctx ends. Each replica may run it;
// they delete the same expired rows and nothing else.
func (l *Limiter) SweepEvery(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := l.Sweep(ctx); err != nil && ctx.Err() == nil {
				log.Printf("[ratelimit] sweep %s: %v", l.table, err)
			}
		}
	}
}

// lockID is the advisory lock for a key: the first 8 bytes of its hash. Two
// keys sharing one only wait for each other.
func lockID(hash []byte) int64 {
	return int64(binary.BigEndian.Uint64(hash[:8]))
}
