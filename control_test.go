package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// fakeCore answers the control-plane calls a plugin makes and records them.
type fakeCore struct {
	mu          sync.Mutex
	replies     []string // heartbeat bodies to send, in order; then a plain ack
	heartbeats  []map[string]any
	results     []map[string]any
	deregisters int
	srv         *httptest.Server
}

func newFakeCore(t *testing.T, replies ...string) *fakeCore {
	f := &fakeCore{replies: replies}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.URL.Path == "/_core/register":
			w.Write([]byte(`{"plugin_id":"schoolyze-1","plugin_token":"tok"}`))
		case r.URL.Path == "/_core/heartbeat":
			f.heartbeats = append(f.heartbeats, body)
			if len(f.replies) > 0 {
				w.Write([]byte(f.replies[0]))
				f.replies = f.replies[1:]
				return
			}
			w.Write([]byte(`{"acknowledged":true}`))
		case strings.HasPrefix(r.URL.Path, "/_core/commands/"):
			body["path"] = r.URL.Path
			f.results = append(f.results, body)
			w.Write([]byte(`{"success":true}`))
		case r.URL.Path == "/_core/deregister":
			f.deregisters++
			w.Write([]byte(`{"success":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCore) snapshot() (beats, results []map[string]any, deregs int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.heartbeats...), append([]map[string]any(nil), f.results...), f.deregisters
}

type fakeDB struct {
	mu      sync.Mutex
	source  string
	version int64
	reloads int
	err     error
	// next is the version a successful reload moves to.
	next int64
}

func (d *fakeDB) DBState() (string, int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.source, d.version
}

func (d *fakeDB) Reload(context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reloads++
	if d.err != nil {
		return d.err
	}
	d.version = d.next
	return nil
}

func (d *fakeDB) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.reloads
}

func testPlugin(core *fakeCore) *Plugin {
	p := New(Config{Name: "schoolyze", CoreURL: core.srv.URL, PluginAddr: "127.0.0.1:0", APIKey: "k"})
	p.heartbeatEvery = 10 * time.Millisecond
	return p
}

// runUntil runs p until cond holds or a second passes, then stops it unless it
// already stopped itself. It returns Run's error and whether Run ended on its
// own.
func runUntil(t *testing.T, p *Plugin, cond func() bool) (error, bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	deadline := time.After(time.Second)
	for !cond() {
		select {
		case err := <-done:
			return err, true
		case <-deadline:
			t.Fatal("condition not met within a second")
		case <-time.After(5 * time.Millisecond):
		}
	}
	select {
	case err := <-done:
		return err, true
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	return <-done, false
}

func TestFetchDBConfig(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		switch body["plugin"] {
		case "schoolyze":
			w.Write([]byte(`{"dsn":"postgres://u:p@h/db","max_open":12,"max_idle":3,"conn_max_lifetime_s":60,"conn_max_idle_s":30,"version":9}`))
		case "unset":
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error":"no database connection is configured"}`))
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte(`{"error":"Core cannot open stored connections"}`))
		}
	}))
	defer srv.Close()
	ctx := context.Background()

	cfg, err := New(Config{Name: "schoolyze", CoreURL: srv.URL}).FetchDBConfig(ctx)
	if err != nil || cfg.DSN != "postgres://u:p@h/db" || cfg.MaxOpen != 12 || cfg.ConnMaxLifetime != time.Minute || cfg.Version != 9 {
		t.Fatalf("%+v %v", cfg, err)
	}
	if _, err := New(Config{Name: "unset", CoreURL: srv.URL}).FetchDBConfig(ctx); !errors.Is(err, ErrDBNotConfigured) {
		t.Errorf("404: %v", err)
	}
	if _, err := New(Config{Name: "other", CoreURL: srv.URL}).FetchDBConfig(ctx); err == nil || !strings.Contains(err.Error(), "cannot open stored") {
		t.Errorf("503 lost Core's reason: %v", err)
	}
}

func TestHeartbeatReportsDBAndReloadsOnNewVersion(t *testing.T) {
	core := newFakeCore(t, `{"acknowledged":true,"config_version":3}`, `{"acknowledged":true,"config_version":4}`)
	db := &fakeDB{source: DBSourceCore, version: 3, next: 4}
	p := testPlugin(core)
	p.AttachDB(db)

	runUntil(t, p, func() bool { return db.count() >= 1 })
	beats, _, _ := core.snapshot()
	if beats[0]["db_source"] != "core" || beats[0]["db_version"].(float64) != 3 {
		t.Fatalf("heartbeat did not report the pool: %v", beats[0])
	}
	if db.count() != 1 {
		t.Fatalf("reloads %d: same version must not reload, a new one must", db.count())
	}
}

func TestEnvManagedPoolIgnoresConfigVersion(t *testing.T) {
	core := newFakeCore(t, `{"acknowledged":true,"config_version":7}`)
	db := &fakeDB{source: DBSourceEnv}
	p := testPlugin(core)
	p.AttachDB(db)
	runUntil(t, p, func() bool { b, _, _ := core.snapshot(); return len(b) >= 2 })
	beats, _, _ := core.snapshot()
	if beats[0]["db_source"] != "env" {
		t.Errorf("reported %v", beats[0])
	}
	if _, has := beats[0]["db_version"]; has {
		t.Error("an env-managed pool reported a Core version")
	}
	if db.count() != 0 {
		t.Fatal("reloaded a pool Core does not manage")
	}
}

func TestFailedReloadIsLoggedNotFatal(t *testing.T) {
	core := newFakeCore(t, `{"acknowledged":true,"config_version":5}`)
	db := &fakeDB{source: DBSourceCore, version: 4, err: errors.New("ping: connection refused")}
	p := testPlugin(core)
	p.AttachDB(db)
	err, stoppedItself := runUntil(t, p, func() bool { return db.count() >= 1 })
	if stoppedItself || err != nil {
		t.Fatalf("a failed reload stopped the plugin: %v", err)
	}
	if _, v := db.DBState(); v != 4 {
		t.Fatalf("version moved to %d after a failed reload", v)
	}
}

func TestReloadCommandReportsResult(t *testing.T) {
	core := newFakeCore(t, `{"acknowledged":true,"command":{"id":42,"kind":"reload"}}`)
	db := &fakeDB{source: DBSourceCore, version: 1, next: 2}
	p := testPlugin(core)
	p.AttachDB(db)
	runUntil(t, p, func() bool { _, r, _ := core.snapshot(); return len(r) >= 1 })
	_, results, _ := core.snapshot()
	r := results[0]
	if r["path"] != "/_core/commands/42/result" || r["ok"] != true || r["plugin_token"] != "tok" || !strings.Contains(r["message"].(string), "version 2") {
		t.Fatalf("%v", r)
	}
}

func TestReloadCommandWithoutHotReloadRestarts(t *testing.T) {
	core := newFakeCore(t, `{"acknowledged":true,"command":{"id":7,"kind":"reload"}}`)
	db := &fakeDB{source: DBSourceCore, version: 1, err: ErrRestartToReload}
	p := testPlugin(core)
	p.AttachDB(db)
	err, stoppedItself := runUntil(t, p, func() bool { return false || p.Restarting() })
	if !stoppedItself {
		// Restarting was observed before Run returned; wait for it.
		t.Log("restart observed before Run returned")
	}
	if err != nil || !p.Restarting() {
		t.Fatalf("err %v restarting %v", err, p.Restarting())
	}
	_, results, deregs := core.snapshot()
	if len(results) != 1 || results[0]["message"] != "restarting to reload" {
		t.Fatalf("%v", results)
	}
	if deregs != 0 {
		t.Fatal("deregistered on a restart")
	}
}

func TestConfigChangeWithoutHotReloadDoesNotRestart(t *testing.T) {
	// Saving in the dashboard must not restart a plugin that cannot swap its
	// pool — only an explicit command may.
	core := newFakeCore(t, `{"acknowledged":true,"config_version":2}`)
	db := &fakeDB{source: DBSourceCore, version: 1, err: ErrRestartToReload}
	p := testPlugin(core)
	p.AttachDB(db)
	_, stoppedItself := runUntil(t, p, func() bool { return db.count() >= 1 })
	if stoppedItself || p.Restarting() {
		t.Fatal("restarted on a config change nobody asked to apply")
	}
}

func TestRestartCommand(t *testing.T) {
	core := newFakeCore(t, `{"acknowledged":true,"command":{"id":9,"kind":"restart"}}`)
	p := testPlugin(core)
	err, stoppedItself := runUntil(t, p, func() bool { return false })
	_ = stoppedItself
	if err != nil || !p.Restarting() {
		t.Fatalf("err %v restarting %v", err, p.Restarting())
	}
	_, results, deregs := core.snapshot()
	if len(results) != 1 || results[0]["ok"] != true || results[0]["message"] != "restarting" {
		t.Fatalf("result not reported before exit: %v", results)
	}
	if deregs != 0 {
		t.Fatal("deregistered on a restart — Core would drop the routes and answer 404")
	}
}

func TestOrdinaryShutdownStillDeregisters(t *testing.T) {
	core := newFakeCore(t)
	p := testPlugin(core)
	runUntil(t, p, func() bool { b, _, _ := core.snapshot(); return len(b) >= 1 })
	if _, _, deregs := core.snapshot(); deregs != 1 {
		t.Fatalf("deregisters %d, want 1", deregs)
	}
	if p.Restarting() {
		t.Fatal("an ordinary shutdown reported as a restart")
	}
}

func TestReloadCommandWithNoPool(t *testing.T) {
	core := newFakeCore(t, `{"acknowledged":true,"command":{"id":3,"kind":"reload"}}`)
	p := testPlugin(core)
	runUntil(t, p, func() bool { _, r, _ := core.snapshot(); return len(r) >= 1 })
	_, results, _ := core.snapshot()
	if results[0]["ok"] != false {
		t.Fatalf("%v", results[0])
	}
}

// A handler that holds a request until Stopping is let go by either way out,
// so Run ends at once instead of after its five seconds. An ordinary request
// still finishes.
func TestStoppingLetsHeldRequestsGo(t *testing.T) {
	for _, c := range []struct{ name, reply string }{
		{"its context", `{"acknowledged":true}`},
		{"a restart from Core", `{"acknowledged":true,"command":{"id":9,"kind":"restart"}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := lis.Addr().String()
			lis.Close()
			core := newFakeCore(t, `{"acknowledged":true}`, c.reply)
			p := testPlugin(core)
			p.cfg.PluginAddr = addr
			p.heartbeatEvery = 200 * time.Millisecond
			asked := make(chan struct{}, 2)
			p.engine.GET("/held", func(c *gin.Context) {
				asked <- struct{}{}
				select {
				case <-p.Stopping().Done():
					c.Status(http.StatusServiceUnavailable)
				case <-time.After(20 * time.Second):
					c.Status(http.StatusOK)
				}
			})
			p.engine.GET("/slow", func(c *gin.Context) {
				asked <- struct{}{}
				time.Sleep(400 * time.Millisecond)
				c.Status(http.StatusOK)
			})

			if p.Stopping().Err() != nil {
				t.Fatal("stopping before Run")
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- p.Run(ctx) }()

			for b, _, _ := core.snapshot(); len(b) == 0; b, _, _ = core.snapshot() {
				time.Sleep(time.Millisecond) // until it is registered
			}
			codes := make(chan string, 2)
			for _, path := range []string{"/held", "/slow"} {
				go func() {
					resp, err := http.Get("http://" + addr + path)
					if err != nil {
						codes <- path + " " + err.Error()
						return
					}
					resp.Body.Close()
					codes <- path + " " + resp.Status[:3]
				}()
			}
			<-asked
			<-asked
			start := time.Now()
			if !strings.Contains(c.reply, "restart") {
				cancel()
			}
			got := map[string]bool{<-codes: true, <-codes: true}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if took := time.Since(start); took > 2*time.Second {
				t.Errorf("Run ended after %s", took)
			}
			if !got["/held 503"] || !got["/slow 200"] {
				t.Errorf("answers: %v", got)
			}
			if p.Stopping().Err() == nil {
				t.Error("not stopping after Run")
			}
		})
	}
}
