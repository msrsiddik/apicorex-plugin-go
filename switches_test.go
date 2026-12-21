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
	signOuts []SignOut
	hold     time.Duration // how long an up-to-date request is held; 0: 2s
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
		case <-time.After(holdFor(f.hold)):
		case <-r.Context().Done():
			return
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	json.NewEncoder(w).Encode(map[string]any{"version": f.version, "switches": f.state, "signouts": f.signOuts})
}

func holdFor(d time.Duration) time.Duration {
	if d == 0 {
		return 2 * time.Second
	}
	return d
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

func (f *fakeIdentity) signOut(so SignOut) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.version++
	f.signOuts = append(f.signOuts, so)
	close(f.changed)
	f.changed = make(chan struct{})
}

func TestFollowSignOuts(t *testing.T) {
	fi := newFakeIdentity()
	at := time.Now().UTC().Truncate(time.Second)
	fi.signOuts = []SignOut{{ID: 1, Scope: SignOutEveryone, At: at}}
	fi.hold = 50 * time.Millisecond // up-to-date answers come back often
	srv := httptest.NewServer(fi)
	defer srv.Close()
	p := New(Config{Name: "edukorno"})

	var mu sync.Mutex
	var got [][]SignOut
	fail, tries := 0, 0
	apply := func(_ context.Context, s []SignOut) error {
		mu.Lock()
		defer mu.Unlock()
		tries++
		if fail > 0 {
			fail--
			return context.DeadlineExceeded
		}
		got = append(got, s)
		return nil
	}
	calls := func() int { mu.Lock(); defer mu.Unlock(); return len(got) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.FollowSwitches(ctx, SwitchesConfig{IdentityURL: srv.URL, Key: "k", OnSignOuts: apply})

	// Once at the start, with what Identity has.
	waitFor(t, "the first sign-outs", func() bool { return calls() == 1 })
	mu.Lock()
	if len(got[0]) != 1 || got[0][0].Scope != SignOutEveryone || !got[0][0].At.Equal(at) {
		t.Errorf("first = %+v", got[0])
	}
	mu.Unlock()
	if so := p.SignOuts(); len(so) != 1 || so[0].ID != 1 {
		t.Errorf("SignOuts() = %+v", so)
	}

	// Not again while nothing changes, though answers keep coming.
	time.Sleep(300 * time.Millisecond)
	if n := calls(); n != 1 {
		t.Fatalf("applied %d times with nothing new", n)
	}

	// A new one: applied again, the whole list; a failure is retried.
	mu.Lock()
	fail = 1
	mu.Unlock()
	fi.signOut(SignOut{ID: 2, Scope: SignOutTenant, TenantID: "t1", TenantSlug: "demo", At: at})
	waitFor(t, "the retried sign-outs", func() bool { return calls() == 2 })
	mu.Lock()
	if last := got[1]; len(last) != 2 || last[1].TenantSlug != "demo" || last[1].TenantID != "t1" {
		t.Errorf("second = %+v", last)
	}
	mu.Unlock()
	time.Sleep(300 * time.Millisecond)
	if n := calls(); n != 2 {
		t.Fatalf("applied %d times after the retry, want 2", n)
	}

	// A failure keeps failing: retried with backoff, not in a tight loop.
	mu.Lock()
	fail, tries = 1000, 0
	mu.Unlock()
	fi.signOut(SignOut{ID: 3, Scope: SignOutAppVersion, Below: "1.4.0", At: at})
	time.Sleep(500 * time.Millisecond)
	mu.Lock()
	if tries < 1 || tries > 2 {
		t.Errorf("%d tries in half a second of failing, want 1 or 2 (backoff)", tries)
	}
	fail = 0
	mu.Unlock()
	waitFor(t, "the sign-outs once they apply", func() bool { return calls() == 3 })

	// A switch change with no new sign-out applies the list again: harmless,
	// as applying must be.
	fi.set("payments", SwitchState{Paused: true})
	waitFor(t, "the pause", func() bool { return p.SwitchPaused("payments") })
}

func TestOlderVersion(t *testing.T) {
	for _, c := range []struct {
		v, than string
		want    bool
	}{
		{"1.2.0", "1.10.0", true},
		{"1.10.0", "1.2.0", false},
		{"1.4", "1.4.0", false},
		{"1.4", "1.4.1", true},
		{"1.4.1", "1.4", false},
		{"v2.0.1+15", "2.0.2", true},
		{"2.0.1-beta", "2.0.1", false},
		{"", "1.0", false},
		{"1.0", "", false},
		{"abc", "1.0", false},
		{"1.2.3.4.5", "9", false},
		{"99999999", "1", false},
		{"1", "99999999", false},
	} {
		if got := OlderVersion(c.v, c.than); got != c.want {
			t.Errorf("OlderVersion(%q, %q) = %v, want %v", c.v, c.than, got, c.want)
		}
	}
}
