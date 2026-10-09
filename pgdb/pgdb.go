// Package pgdb is a Postgres pool for ApiCoreX plugins: where to connect comes
// from Core (set in the gateway dashboard) or from DATABASE_URL, every tenant
// query runs in a transaction scoped to the tenant's schema, and a change made
// in the dashboard is picked up without a restart.
//
// A separate package so a plugin with no database does not pull in a driver.
//
//	p := plugin.New(cfg)
//	db, err := pgdb.Open(ctx, p)
//	...
//	err = db.WithTenant(ctx, plugin.SchemaName(c), func(tx *sql.Tx) error { ... })
package pgdb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver
	plugin "github.com/msrsiddik/apicorex-plugin-go"
)

// ErrNoSchema is returned by WithTenant when the schema is empty. Without the
// check a missing header would run the query against the connection's default
// search_path — silently reading the wrong tenant's data instead of failing.
var ErrNoSchema = errors.New("pgdb: missing tenant schema")

// Pool settings used with DATABASE_URL when the DB_* variables do not say
// otherwise. The same as Core's built-ins, so a plugin behaves alike whichever
// way it is configured.
const (
	defaultMaxOpen         = 10
	defaultMaxIdle         = 2
	defaultConnMaxLifetime = 30 * time.Minute
	defaultConnMaxIdleTime = 5 * time.Minute
)

// oldPoolGrace is how long a replaced pool is kept before it is closed, so a
// transaction that began on it just before a reload finishes there rather
// than having its connection closed underneath it.
const oldPoolGrace = time.Minute

// Option configures Open.
type Option func(*options)

type options struct {
	beforeTx    func(context.Context, *sql.Tx) error
	noHotReload bool
	getenv      func(string) string
	maxBackoff  time.Duration
}

// BeforeTx runs fn at the start of every WithTenant and InTx transaction,
// after search_path is set — for per-transaction settings such as the session
// TimeZone. Use SET LOCAL or set_config(..., true) in it: anything session-wide
// would outlive the transaction and reach the next request on that connection.
func BeforeTx(fn func(ctx context.Context, tx *sql.Tx) error) Option {
	return func(o *options) { o.beforeTx = fn }
}

// WithoutHotReload is for a plugin that hands the pool to something that keeps
// it — an ORM client built once at startup. Reloading would swap a pool that
// client never sees, so a reload asked for from the dashboard restarts the
// plugin instead, and a config change otherwise waits for that.
func WithoutHotReload() Option {
	return func(o *options) { o.noHotReload = true }
}

// Control is the part of a plugin runtime pgdb needs: asking Core for the
// config, and joining the heartbeat so Core's version and commands reach the
// pool. *plugin.Plugin implements it. A plugin with a runtime of its own can
// implement the same two methods — the protocol is in PLUGIN_GUIDE.md — and
// use this pool unchanged.
type Control interface {
	FetchDBConfig(ctx context.Context) (plugin.DBConfig, error)
	AttachDB(plugin.DBHook)
}

// DB is the plugin's pool.
type DB struct {
	p      Control
	opts   options
	source string // plugin.DBSourceCore or plugin.DBSourceEnv

	cur     atomic.Pointer[sql.DB]
	dsn     atomic.Pointer[string]
	version atomic.Int64
	reload  sync.Mutex
}

// Open connects and attaches the pool to p's heartbeat. Call it before p.Run.
//
// DATABASE_URL in the environment wins: local development, tests and a
// deployment not yet moved to the dashboard keep working, and the dashboard
// shows the plugin as configured by its environment. Otherwise the connection
// comes from Core.
//
// Open waits — retrying with backoff, as registration does — until it has a
// pool that answers a ping, or ctx ends. With config from Core, every attempt
// fetches it again, so a DSN fixed in the dashboard while this waits is the
// one the next attempt uses.
func Open(ctx context.Context, p Control, opts ...Option) (*DB, error) {
	o := options{getenv: os.Getenv, maxBackoff: 30 * time.Second}
	for _, opt := range opts {
		opt(&o)
	}
	db := &DB{p: p, opts: o, source: plugin.DBSourceCore}

	var fetch func(context.Context) (plugin.DBConfig, error)
	if dsn := o.getenv("DATABASE_URL"); dsn != "" {
		db.source = plugin.DBSourceEnv
		cfg := envConfig(dsn, o.getenv)
		fetch = func(context.Context) (plugin.DBConfig, error) { return cfg, nil }
	} else {
		fetch = p.FetchDBConfig
	}

	backoff := time.Second
	for attempt := 1; ; attempt++ {
		cfg, err := fetch(ctx)
		if err == nil {
			var pool *sql.DB
			if pool, err = connect(ctx, cfg); err == nil {
				db.cur.Store(pool)
				db.dsn.Store(&cfg.DSN)
				db.version.Store(cfg.Version)
				p.AttachDB(db)
				log.Printf("[pgdb] connected (%s, max %d open, %d idle)", db.describe(), cfg.MaxOpen, cfg.MaxIdle)
				return db, nil
			}
		}
		// Every attempt at first, then every fifth, so a long wait is visible
		// without filling the log.
		if attempt <= 3 || attempt%5 == 0 {
			log.Printf("[pgdb] waiting for a database (%s, attempt %d): %v", db.sourceName(), attempt, err)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("pgdb: no database before shutdown: %w", errors.Join(ctx.Err(), err))
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > o.maxBackoff {
			backoff = o.maxBackoff
		}
	}
}

// connect opens a pool for cfg and checks it with a ping.
func connect(ctx context.Context, cfg plugin.DBConfig) (*sql.DB, error) {
	pool, err := sql.Open("pgx", cfg.DSN)
	if err != nil {
		return nil, err
	}
	pool.SetMaxOpenConns(cfg.MaxOpen)
	pool.SetMaxIdleConns(cfg.MaxIdle)
	pool.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	pool.SetConnMaxIdleTime(cfg.ConnMaxIdleTime)

	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.PingContext(pctx); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

// envConfig reads pool settings for a DATABASE_URL deployment. A malformed
// value logs and falls back rather than failing: a typo in a pool size should
// not keep the plugin from starting.
func envConfig(dsn string, getenv func(string) string) plugin.DBConfig {
	cfg := plugin.DBConfig{
		DSN:             dsn,
		MaxOpen:         defaultMaxOpen,
		MaxIdle:         defaultMaxIdle,
		ConnMaxLifetime: defaultConnMaxLifetime,
		ConnMaxIdleTime: defaultConnMaxIdleTime,
	}
	intVar := func(name string, dst *int, min int) {
		if v := getenv(name); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n >= min {
				*dst = n
			} else {
				log.Printf("[pgdb] %s=%q is not a number >= %d; using %d", name, v, min, *dst)
			}
		}
	}
	durVar := func(name string, dst *time.Duration) {
		if v := getenv(name); v != "" {
			if d, err := time.ParseDuration(v); err == nil && d >= 0 {
				*dst = d
			} else {
				log.Printf("[pgdb] %s=%q is not a duration; using %s", name, v, *dst)
			}
		}
	}
	intVar("DB_MAX_OPEN_CONNS", &cfg.MaxOpen, 1)
	intVar("DB_MAX_IDLE_CONNS", &cfg.MaxIdle, 0)
	durVar("DB_CONN_MAX_LIFETIME", &cfg.ConnMaxLifetime)
	durVar("DB_CONN_MAX_IDLE_TIME", &cfg.ConnMaxIdleTime)
	if cfg.MaxIdle > cfg.MaxOpen {
		cfg.MaxIdle = cfg.MaxOpen
	}
	return cfg
}

func (db *DB) sourceName() string {
	if db.source == plugin.DBSourceEnv {
		return "DATABASE_URL"
	}
	return "config from Core"
}

func (db *DB) describe() string {
	if db.source == plugin.DBSourceEnv {
		return "DATABASE_URL"
	}
	return fmt.Sprintf("config version %d from Core", db.version.Load())
}

// SQL returns the current pool. Hold it only for the call at hand: after a
// reload it is the old pool, kept just long enough for work already running
// on it to finish.
func (db *DB) SQL() *sql.DB { return db.cur.Load() }

// DSN is the connection string the current pool was opened with, for the few
// things that cannot go through a *sql.DB: pg_dump, or a connector that sets
// session state on each new connection. It holds a password — never log it.
// Like SQL, read it per use; after a reload it is the new one.
func (db *DB) DSN() string { return *db.dsn.Load() }

// DBState implements plugin.DBHook.
func (db *DB) DBState() (string, int64) {
	if db.source == plugin.DBSourceEnv {
		return plugin.DBSourceEnv, 0
	}
	return plugin.DBSourceCore, db.version.Load()
}

// Reload implements plugin.DBHook: fetch the config from Core again, check
// the new pool, and only then switch to it. If anything fails the old pool
// stays — a mistyped DSN in the dashboard must not take a running plugin
// down.
func (db *DB) Reload(ctx context.Context) error {
	if db.source == plugin.DBSourceEnv {
		return errors.New("pgdb: this plugin uses DATABASE_URL from its environment; Core's config does not apply")
	}
	if db.opts.noHotReload {
		return plugin.ErrRestartToReload
	}
	db.reload.Lock()
	defer db.reload.Unlock()

	cfg, err := db.p.FetchDBConfig(ctx)
	if err != nil {
		return fmt.Errorf("pgdb: fetch config: %w", err)
	}
	pool, err := connect(ctx, cfg)
	if err != nil {
		return fmt.Errorf("pgdb: new pool (version %d) does not connect, keeping version %d: %w", cfg.Version, db.version.Load(), err)
	}
	old := db.cur.Swap(pool)
	db.dsn.Store(&cfg.DSN)
	db.version.Store(cfg.Version)
	if old != nil {
		time.AfterFunc(oldPoolGrace, func() { old.Close() })
	}
	return nil
}

// Close closes the current pool.
func (db *DB) Close() error { return db.cur.Load().Close() }

// WithTenant runs fn in a transaction scoped to one tenant's schema, committing
// if fn returns nil.
//
// Every tenant query goes through here. SET LOCAL lasts only for the
// transaction, so a pooled connection carries no tenant between requests.
// The schema comes from Core (plugin.SchemaName), never from user input; it is
// still quoted as an identifier rather than pasted in.
func (db *DB) WithTenant(ctx context.Context, schema string, fn func(*sql.Tx) error) error {
	if schema == "" {
		return ErrNoSchema
	}
	return db.inTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "SET LOCAL search_path TO "+pgx.Identifier{schema}.Sanitize())
		return err
	}, fn)
}

// InTx runs fn in a transaction with no tenant schema set, for the few tables
// that belong to the plugin as a whole rather than to any tenant.
func (db *DB) InTx(ctx context.Context, fn func(*sql.Tx) error) error {
	return db.inTx(ctx, nil, fn)
}

func (db *DB) inTx(ctx context.Context, setup, fn func(*sql.Tx) error) error {
	tx, err := db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if setup != nil {
		if err := setup(tx); err != nil {
			return err
		}
	}
	if db.opts.beforeTx != nil {
		if err := db.opts.beforeTx(ctx, tx); err != nil {
			return err
		}
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
