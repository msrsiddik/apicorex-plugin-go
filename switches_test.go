package plugin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// fakeIdentity long-polls like Identity: it holds a request that is up to
// date until the test changes something.
type fakeIdentity struct {
	mu       sync.Mutex
	version  int64
	state    map[string]SwitchState
	changed  chan struct{}
	down     bool
	key      string
	enforces string
	calls    int
}

func newFakeIdentity() *fakeIdentity {
	return &fakeIdentity{version: 1, state: map[string]SwitchState{"signups": {}}, changed: make(chan struct{})}
}

func (f *fakeIdentity) set(key string, s SwitchState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.version++
	f.state[key] = s
	close(f.changed)
	f.changed = make(chan struct{})
}

func (f *fakeIdentity) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.key, f.enforces = r.Header.Get("X-Plugin-Key"), r.URL.Query().Get("enforces")
	f.calls++
	if f.down {
		f.mu.Unlock()
		// A JSON body, as a refusal has: it must not read as "no switches".
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"a caller key is required"}`))
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	ch := f.changed
	held := after == f.version
	f.mu.Unlock()
	if held {
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
			return
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	json.NewEncoder(w).Encode(map[string]any{"version": f.version, "switches": f.state})
}

func waitFor(t *testing.T, what string, cond func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for time.Since(start) < 3*time.Second {
		if cond() {
			return time.Since(start)
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
	return 0
}

func TestFollowSwitches(t *testing.T) {
	fi := newFakeIdentity()
	srv := httptest.NewServer(fi)
	defer srv.Close()
	p := New(Config{Name: "edukorno"})
	if _, known := p.Switch("signups"); known || p.SwitchPaused("signups") {
		t.Fatal("known before following")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.FollowSwitches(ctx, SwitchesConfig{IdentityURL: srv.URL + "/", Key: "k-edu", Enforces: []string{"payments", "live_join"}})
	waitFor(t, "the first answer", func() bool { _, known := p.Switch("signups"); return known })
	fi.mu.Lock()
	if fi.key != "k-edu" || fi.enforces != "payments,live_join" {
		t.Errorf("sent key %q enforces %q", fi.key, fi.enforces)
	}
	fi.mu.Unlock()

	// Up to date, the plugin's request is held, not repeated.
	time.Sleep(300 * time.Millisecond)
	fi.mu.Lock()
	if fi.calls > 2 {
		t.Errorf("%d requests while nothing changed", fi.calls)
	}
	fi.mu.Unlock()

	// A pause reaches the plugin while its request is held: no polling delay.
	fi.set("payments", SwitchState{Paused: true})
	if took := waitFor(t, "the pause", func() bool { return p.SwitchPaused("payments") }); took > time.Second {
		t.Fatalf("took %s", took)
	}

	// The gate answers 503 while paused, and serves once resumed.
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/pay", p.PauseGate("payments"), func(c *gin.Context) { c.Status(http.StatusTeapot) })
	call := func() int {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/pay", nil))
		return w.Code
	}
	if code := call(); code != http.StatusServiceUnavailable {
		t.Fatalf("paused route: %d", code)
	}

	// Identity down: the last known state holds.
	fi.mu.Lock()
	fi.down = true
	fi.mu.Unlock()
	fi.set("signups", SwitchState{Paused: true}) // wakes the held request into the failure
	time.Sleep(100 * time.Millisecond)
	if !p.SwitchPaused("payments") {
		t.Fatal("forgot a pause while Identity was down")
	}
	fi.mu.Lock()
	fi.down = false
	fi.mu.Unlock()
	fi.set("payments", SwitchState{})
	waitFor(t, "the resume after Identity is back", func() bool { return !p.SwitchPaused("payments") })
	if code := call(); code != http.StatusTeapot {
		t.Fatalf("resumed route: %d", code)
	}
}

func TestTimedPauseEndsInThePlugin(t *testing.T) {
	p := New(Config{Name: "edukorno"})
	past, future := time.Now().Add(-time.Second), time.Now().Add(time.Hour)
	p.switches.known = true
	p.switches.state = map[string]SwitchState{"a": {Paused: true, Until: &past}, "b": {Paused: true, Until: &future}}
	if p.SwitchPaused("a") || !p.SwitchPaused("b") {
		t.Fatal("until not honoured")
	}
}
