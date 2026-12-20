package ratelimit

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// These tests need a Postgres they may create a schema in:
//
//	TEST_DATABASE_URL=postgres://user:pass@localhost:5432/db?sslmode=disable go test ./ratelimit
//
// Without it they skip, so `go test ./...` stays runnable anywhere.
func testDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	schema := "rl_test_" + hex.EncodeToString(b)
	if _, err := db.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
		_ = db.Close()
	})
	return db, schema + ".hits"
}

func newLimiter(t *testing.T, db *sql.DB, table string) *Limiter {
	t.Helper()
	l, err := New(db, table)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return l
}

func rows(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestTakeAllowsMaxThenRefusesWithoutRecording(t *testing.T) {
	db, table := testDB(t)
	l := newLimiter(t, db, table)
	ctx := context.Background()
	lim := Limit{Lane: "password", Key: "a@x.test", Max: 3, Window: time.Hour}
	for i := 0; i < 3; i++ {
		if _, err := l.Take(ctx, lim); err != nil {
			t.Fatalf("take %d: %v", i+1, err)
		}
	}
	_, err := l.Take(ctx, lim)
	var le *LimitedError
	if !errors.As(err, &le) || !errors.Is(err, ErrLimited) {
		t.Fatalf("4th take: %v", err)
	}
	if le.Lane != "password" || le.RetryAfter < 59*time.Minute || le.RetryAfter > time.Hour {
		t.Errorf("refusal %+v", le)
	}
	if le.Seconds() < 3540 {
		t.Errorf("Seconds() = %d", le.Seconds())
	}
	if n := rows(t, db, table); n != 3 {
		t.Errorf("a refused take was recorded: %d rows", n)
	}
	if err := l.Peek(ctx, lim); !errors.Is(err, ErrLimited) {
		t.Errorf("Peek: %v", err)
	}
	// Another key and another lane are other counters.
	if _, err := l.Take(ctx, Limit{Lane: "password", Key: "b@x.test", Max: 3, Window: time.Hour}); err != nil {
		t.Errorf("other key: %v", err)
	}
	if _, err := l.Take(ctx, Limit{Lane: "register", Key: "a@x.test", Max: 3, Window: time.Hour}); err != nil {
		t.Errorf("other lane: %v", err)
	}
}

func TestWindowSlides(t *testing.T) {
	db, table := testDB(t)
	l := newLimiter(t, db, table)
	ctx := context.Background()
	lim := Limit{Lane: "otp_send", Key: "01700000000", Max: 2, Window: 1500 * time.Millisecond}
	for i := 0; i < 2; i++ {
		if _, err := l.Take(ctx, lim); err != nil {
			t.Fatal(err)
		}
	}
	var le *LimitedError
	if _, err := l.Take(ctx, lim); !errors.As(err, &le) || le.RetryAfter > 1500*time.Millisecond {
		t.Fatalf("expected a refusal within the window: %v", err)
	}
	time.Sleep(le.RetryAfter + 100*time.Millisecond)
	if _, err := l.Take(ctx, lim); err != nil {
		t.Errorf("after the window: %v", err)
	}
}

func TestReleaseAndReset(t *testing.T) {
	db, table := testDB(t)
	l := newLimiter(t, db, table)
	ctx := context.Background()
	lim := Limit{Lane: "password", Key: "c@x.test", Max: 2, Window: time.Hour}
	ip := Limit{Lane: "password_ip", Key: "10.0.0.1", Max: 10, Window: time.Hour}
	tk, err := l.Take(ctx, lim, ip)
	if err != nil {
		t.Fatal(err)
	}
	if err := tk.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tk.Release(ctx); err != nil {
		t.Fatal("second release:", err)
	}
	if n := rows(t, db, table); n != 0 {
		t.Errorf("release left %d rows", n)
	}
	for i := 0; i < 2; i++ {
		if _, err := l.Take(ctx, lim, ip); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Reset(ctx, "password", "c@x.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Take(ctx, lim); err != nil {
		t.Errorf("after reset: %v", err)
	}
	if n := rows(t, db, table); n != 3 {
		t.Errorf("reset touched another counter: %d rows, want the ip's 2 + 1", n)
	}
	var nilTicket *Ticket
	if err := nilTicket.Release(ctx); err != nil {
		t.Error(err)
	}
}

// Every limit must have room, and a refusal records none of them.
func TestOneFullLimitRefusesTheWholeTake(t *testing.T) {
	db, table := testDB(t)
	l := newLimiter(t, db, table)
	ctx := context.Background()
	pair := Limit{Lane: "password", Key: "d@x.test|10.0.0.2", Max: 1, Window: time.Hour}
	addr := Limit{Lane: "password_ip", Key: "10.0.0.2", Max: 50, Window: time.Hour}
	if _, err := l.Take(ctx, pair, addr); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Take(ctx, addr, pair); !errors.Is(err, ErrLimited) {
		t.Fatalf("want refusal, got %v", err)
	}
	if n := rows(t, db, table); n != 2 {
		t.Errorf("refusal recorded on the limit with room: %d rows", n)
	}
}

func TestSwitchedOffLimitsAreSkipped(t *testing.T) {
	db, table := testDB(t)
	l := newLimiter(t, db, table)
	ctx := context.Background()
	for _, lim := range []Limit{
		{Lane: "a", Key: "k", Max: 0, Window: time.Hour},
		{Lane: "a", Key: "", Max: 1, Window: time.Hour},
		{Lane: "a", Key: "k", Max: 1},
		{Key: "k", Max: 1, Window: time.Hour},
	} {
		for i := 0; i < 3; i++ {
			if _, err := l.Take(ctx, lim); err != nil {
				t.Fatalf("%+v: %v", lim, err)
			}
		}
	}
	if n := rows(t, db, table); n != 0 {
		t.Errorf("%d rows for skipped limits", n)
	}
}

// What the table holds says nothing about whom it counts.
func TestKeysAreStoredHashed(t *testing.T) {
	db, table := testDB(t)
	l := newLimiter(t, db, table)
	if _, err := l.Take(context.Background(), Limit{Lane: "otp_send", Key: "01711111111", Max: 5, Window: time.Hour}); err != nil {
		t.Fatal(err)
	}
	var h []byte
	if err := db.QueryRow(`SELECT key_hash FROM ` + table).Scan(&h); err != nil {
		t.Fatal(err)
	}
	if len(h) != 32 || bytes.Contains(h, []byte("01711111111")) {
		t.Errorf("key_hash %x", h)
	}
}

func TestSweepDeletesOnlyExpired(t *testing.T) {
	db, table := testDB(t)
	l := newLimiter(t, db, table)
	ctx := context.Background()
	if _, err := l.Take(ctx, Limit{Lane: "a", Key: "short", Max: 5, Window: 50 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Take(ctx, Limit{Lane: "a", Key: "long", Max: 5, Window: time.Hour}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	n, err := l.Sweep(ctx)
	if err != nil || n != 1 {
		t.Fatalf("swept %d, %v", n, err)
	}
	if rows(t, db, table) != 1 {
		t.Error("sweep took a live hit")
	}
}

func TestNewRefusesATableNameThatIsNotOne(t *testing.T) {
	db := &sql.DB{}
	for _, name := range []string{"", "hits; DROP TABLE x", "a.b.c", "Hits", `"q"`} {
		if _, err := New(db, name); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
	if _, err := New(nil, "hits"); err == nil {
		t.Error("accepted no database")
	}
}

// The point of keeping this in Postgres: two copies of a service, each with its
// own connection pool, hammering one key at once still let exactly Max through.
func TestTwoReplicasShareOneLimit(t *testing.T) {
	db, table := testDB(t)
	newLimiter(t, db, table)
	dsn := os.Getenv("TEST_DATABASE_URL")
	var replicas [2]*Limiter
	for i := range replicas {
		pool, err := sql.Open("pgx", dsn)
		if err != nil {
			t.Fatal(err)
		}
		pool.SetMaxOpenConns(8)
		t.Cleanup(func() { _ = pool.Close() })
		replicas[i], _ = New(pool, table)
	}
	const max = 7
	lim := Limit{Lane: "password", Key: "victim@x.test", Max: max, Window: time.Hour}
	var allowed, refused atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := replicas[i%2].Take(context.Background(), lim)
			switch {
			case err == nil:
				allowed.Add(1)
			case errors.Is(err, ErrLimited):
				refused.Add(1)
			default:
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if allowed.Load() != max || refused.Load() != 60-max {
		t.Errorf("allowed %d, refused %d; want %d and %d", allowed.Load(), refused.Load(), max, 60-max)
	}
}
