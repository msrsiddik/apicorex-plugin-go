package pgdb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	plugin "github.com/msrsiddik/apicorex-plugin-go"
)

// These tests need a Postgres they may create schemas in:
//
//	TEST_DATABASE_URL=postgres://user:pass@localhost:5432/db?sslmode=disable go test ./pgdb
//
// Without it they skip, so `go test ./...` stays runnable anywhere.
func testDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	return dsn
}

func withEnv(m map[string]string) Option {
	return func(o *options) { o.getenv = func(k string) string { return m[k] } }
}

func fastRetry() Option { return func(o *options) { o.maxBackoff = 20 * time.Millisecond } }

// fakeCore serves /_core/config/db from whatever reply holds at the time.
type fakeCore struct {
	mu    sync.Mutex
	reply func() (int, string)
	calls int
	srv   *httptest.Server
}

func newFakeCore(t *testing.T) *fakeCore {
	f := &fakeCore{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.calls++
		status, body := f.reply()
		f.mu.Unlock()
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCore) serve(dsn string, maxOpen int, version int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reply = func() (int, string) {
		return http.StatusOK, fmt.Sprintf(`{"dsn":%q,"max_open":%d,"max_idle":1,"conn_max_lifetime_s":600,"conn_max_idle_s":60,"version":%d}`, dsn, maxOpen, version)
	}
}

func (f *fakeCore) plugin() *plugin.Plugin {
	return plugin.New(plugin.Config{Name: "schoolyze", CoreURL: f.srv.URL, APIKey: "k"})
}

func open(t *testing.T, p *plugin.Plugin, opts ...Option) *DB {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	db, err := Open(ctx, p, append([]Option{fastRetry()}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func wrongPassword(t *testing.T, dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(u.User.Username(), "definitely-not-the-password")
	return u.String()
}

func TestEnvWinsOverCore(t *testing.T) {
	dsn := testDSN(t)
	core := newFakeCore(t)
	core.reply = func() (int, string) { return http.StatusInternalServerError, "must not be asked" }
	db := open(t, core.plugin(), withEnv(map[string]string{"DATABASE_URL": dsn, "DB_MAX_OPEN_CONNS": "4"}))

	if src, _ := db.DBState(); src != plugin.DBSourceEnv {
		t.Fatalf("source %q", src)
	}
	if core.calls != 0 {
		t.Fatal("asked Core although DATABASE_URL is set")
	}
	if got := db.SQL().Stats().MaxOpenConnections; got != 4 {
		t.Errorf("max open %d, want 4 from DB_MAX_OPEN_CONNS", got)
	}
	if err := db.Reload(context.Background()); err == nil {
		t.Error("reloaded a pool Core does not manage")
	}
}

func TestConfigFromCore(t *testing.T) {
	dsn := testDSN(t)
	core := newFakeCore(t)
	core.serve(dsn, 3, 7)
	db := open(t, core.plugin(), withEnv(nil))
	if src, v := db.DBState(); src != plugin.DBSourceCore || v != 7 {
		t.Fatalf("%s %d", src, v)
	}
	if got := db.SQL().Stats().MaxOpenConnections; got != 3 {
		t.Errorf("max open %d, want Core's 3", got)
	}
}

func TestOpenWaitsForConfigAndRefetches(t *testing.T) {
	// Not configured, then configured wrongly, then fixed — as an operator
	// would do it in the dashboard while the plugin waits.
	dsn := testDSN(t)
	core := newFakeCore(t)
	n := 0
	core.reply = func() (int, string) {
		n++
		switch {
		case n == 1:
			return http.StatusNotFound, `{"error":"not configured"}`
		case n == 2:
			return http.StatusOK, fmt.Sprintf(`{"dsn":%q,"max_open":2,"max_idle":1,"version":1}`, wrongPassword(t, dsn))
		default:
			return http.StatusOK, fmt.Sprintf(`{"dsn":%q,"max_open":2,"max_idle":1,"version":2}`, dsn)
		}
	}
	db := open(t, core.plugin(), withEnv(nil))
	if _, v := db.DBState(); v != 2 {
		t.Fatalf("version %d, want the fixed one", v)
	}
}

func TestOpenGivesUpWhenContextEnds(t *testing.T) {
	core := newFakeCore(t)
	core.reply = func() (int, string) { return http.StatusNotFound, `{"error":"not configured"}` }
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := Open(ctx, core.plugin(), withEnv(nil), fastRetry()); err == nil || !errors.Is(err, plugin.ErrDBNotConfigured) {
		t.Fatalf("want an error naming the cause, got %v", err)
	}
}

func TestReloadSwapsAndKeepsOldPoolOnFailure(t *testing.T) {
	dsn := testDSN(t)
	core := newFakeCore(t)
	core.serve(dsn, 3, 1)
	db := open(t, core.plugin(), withEnv(nil))
	first := db.SQL()

	core.serve(dsn, 5, 2)
	if err := db.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if db.DSN() != dsn {
		t.Errorf("DSN() does not report the pool's connection string")
	}
	if _, v := db.DBState(); v != 2 || db.SQL() == first || db.SQL().Stats().MaxOpenConnections != 5 {
		t.Fatalf("not swapped: version %d, max open %d", v, db.SQL().Stats().MaxOpenConnections)
	}
	// The replaced pool lives on for its grace period, for work already
	// running on it.
	if err := first.Ping(); err != nil {
		t.Fatalf("old pool closed at once: %v", err)
	}

	// A mistyped DSN in the dashboard: the running pool must survive it.
	current := db.SQL()
	core.serve(wrongPassword(t, dsn), 5, 3)
	if err := db.Reload(context.Background()); err == nil {
		t.Fatal("reload with a bad DSN succeeded")
	}
	if _, v := db.DBState(); v != 2 || db.SQL() != current || db.DSN() != dsn {
		t.Fatalf("a failed reload changed the pool (version %d)", v)
	}
	if err := db.SQL().Ping(); err != nil {
		t.Fatalf("pool broken after a failed reload: %v", err)
	}
}

func TestWithoutHotReload(t *testing.T) {
	dsn := testDSN(t)
	core := newFakeCore(t)
	core.serve(dsn, 2, 1)
	db := open(t, core.plugin(), withEnv(nil), WithoutHotReload())
	if err := db.Reload(context.Background()); !errors.Is(err, plugin.ErrRestartToReload) {
		t.Fatalf("got %v", err)
	}
}

func TestWithTenant(t *testing.T) {
	dsn := testDSN(t)
	// One connection, so the test can see whether anything leaks from one
	// transaction onto the next use of the same connection.
	db := open(t, plugin.New(plugin.Config{Name: "x"}), withEnv(map[string]string{"DATABASE_URL": dsn, "DB_MAX_OPEN_CONNS": "1"}))
	ctx := context.Background()

	// A schema name that needs quoting, to prove it is quoted as an
	// identifier rather than pasted in.
	schema := fmt.Sprintf(`pgdb_test_%d "x"`, time.Now().UnixNano())
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := db.SQL().Exec(`CREATE SCHEMA ` + quoted + `; CREATE TABLE ` + quoted + `.notes (body text)`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.SQL().Exec(`DROP SCHEMA ` + quoted + ` CASCADE`) })

	err := db.WithTenant(ctx, schema, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO notes (body) VALUES ('hello')`)
		return err
	})
	if err != nil {
		t.Fatalf("unqualified table not found in the tenant schema: %v", err)
	}

	var path string
	if err := db.SQL().QueryRow(`SHOW search_path`).Scan(&path); err != nil {
		t.Fatal(err)
	}
	if path != `"$user", public` {
		t.Fatalf("search_path leaked past the transaction: %q", path)
	}

	boom := errors.New("boom")
	err = db.WithTenant(ctx, schema, func(tx *sql.Tx) error {
		tx.Exec(`INSERT INTO notes (body) VALUES ('rolled back')`)
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	var n int
	db.SQL().QueryRow(`SELECT count(*) FROM ` + quoted + `.notes`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d rows, want 1 — the failed transaction was not rolled back", n)
	}

	if err := db.WithTenant(ctx, "", func(*sql.Tx) error { return nil }); !errors.Is(err, ErrNoSchema) {
		t.Fatalf("empty schema: %v", err)
	}
}

func TestBeforeTx(t *testing.T) {
	dsn := testDSN(t)
	db := open(t, plugin.New(plugin.Config{Name: "x"}),
		withEnv(map[string]string{"DATABASE_URL": dsn, "DB_MAX_OPEN_CONNS": "1"}),
		BeforeTx(func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `SELECT set_config('TimeZone', 'Asia/Dhaka', true)`)
			return err
		}))
	var inside, after string
	err := db.InTx(context.Background(), func(tx *sql.Tx) error {
		return tx.QueryRow(`SHOW TimeZone`).Scan(&inside)
	})
	if err != nil || inside != "Asia/Dhaka" {
		t.Fatalf("hook did not run: %q %v", inside, err)
	}
	db.SQL().QueryRow(`SHOW TimeZone`).Scan(&after)
	if after == "Asia/Dhaka" {
		t.Fatal("the hook's setting outlived its transaction")
	}
}

func TestEnvConfigFallsBackOnBadValues(t *testing.T) {
	cfg := envConfig("postgres://x", func(k string) string {
		return map[string]string{
			"DB_MAX_OPEN_CONNS":    "lots",
			"DB_MAX_IDLE_CONNS":    "50",
			"DB_CONN_MAX_LIFETIME": "1h",
		}[k]
	})
	if cfg.MaxOpen != defaultMaxOpen {
		t.Errorf("max open %d", cfg.MaxOpen)
	}
	if cfg.MaxIdle != cfg.MaxOpen {
		t.Errorf("idle %d not capped to open %d", cfg.MaxIdle, cfg.MaxOpen)
	}
	if cfg.ConnMaxLifetime != time.Hour || cfg.ConnMaxIdleTime != defaultConnMaxIdleTime {
		t.Errorf("%v %v", cfg.ConnMaxLifetime, cfg.ConnMaxIdleTime)
	}
}
