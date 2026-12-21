package plugin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSettingBoundsClampTheEnvironment(t *testing.T) {
	env := map[string]string{"TRIES": "11", "WINDOW": "1s", "COUNTRIES": "bd, xx", "MODE": "strict"}
	p := New(Config{Name: "identity", CoreURL: "http://unused", APIKey: "k"})
	p.settings.getenv = func(k string) string { return env[k] }
	p.DeclareSettings(
		Setting{Key: "TRIES", Type: SettingInt, Default: "5", Min: "3", Max: "10"},
		Setting{Key: "WINDOW", Type: SettingDuration, Default: "5m", Min: "1m", Max: "1h"},
		Setting{Key: "COUNTRIES", Type: SettingString, Default: "bd", Allowed: []string{"bd", "in"}},
		Setting{Key: "MODE", Type: SettingString, Default: "lax", Allowed: []string{"lax", "strict"}},
	)
	if got := p.SettingInt("TRIES"); got != 10 {
		t.Errorf("above max: %d", got)
	}
	env["TRIES"] = "1"
	if got := p.SettingInt("TRIES"); got != 3 {
		t.Errorf("below min: %d", got)
	}
	env["TRIES"] = "7"
	if got := p.SettingInt("TRIES"); got != 7 {
		t.Errorf("in range: %d", got)
	}
	if got := p.SettingDuration("WINDOW"); got != time.Minute {
		t.Errorf("duration below min: %v", got)
	}
	env["WINDOW"] = "3h"
	if got := p.SettingDuration("WINDOW"); got != time.Hour {
		t.Errorf("duration above max: %v", got)
	}
	if got := p.SettingValue("COUNTRIES"); got != "bd" {
		t.Errorf("an item outside allowed: %q", got)
	}
	env["COUNTRIES"] = "bd, in"
	if got := p.SettingValue("COUNTRIES"); got != "bd, in" {
		t.Errorf("allowed list: %q", got)
	}
	if got := p.SettingValue("MODE"); got != "strict" {
		t.Errorf("allowed value: %q", got)
	}
}

func TestSettingBoundsInTheManifest(t *testing.T) {
	s := Setting{Key: "TRIES", Type: SettingInt, Min: "3", Max: "10", Unit: "tries", Risk: SettingRiskSecurity, Safer: SaferLower, Live: true}
	b, _ := json.Marshal(s)
	for _, want := range []string{`"min":"3"`, `"max":"10"`, `"unit":"tries"`, `"risk":"security"`, `"safer":"lower"`, `"live":true`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%s missing from %s", want, b)
		}
	}
	b, _ = json.Marshal(Setting{Key: "X", Type: SettingInt})
	if string(b) != `{"key":"X","type":"int"}` {
		t.Errorf("an old declaration changed shape: %s", b)
	}
}

// liveCore serves settings that the test changes between heartbeats.
type liveCore struct {
	mu      sync.Mutex
	values  map[string]string
	version int64
	fail    bool
	calls   int
}

func (c *liveCore) set(version int64, kv ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.version = version
	for i := 0; i < len(kv); i += 2 {
		c.values[kv[i]] = kv[i+1]
	}
}

func (c *liveCore) server(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.calls++
		if c.fail {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"values": c.values, "version": c.version})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestLiveSettingsApplyWithoutARestart(t *testing.T) {
	core := &liveCore{values: map[string]string{"TRIES": "5"}, version: 1}
	srv := core.server(t)
	p := New(Config{Name: "identity", CoreURL: srv.URL, APIKey: "k"})
	p.settings.getenv = func(string) string { return "" }
	p.DeclareSettings(
		Setting{Key: "TRIES", Type: SettingInt, Default: "5", Live: true},
		Setting{Key: "POOL", Type: SettingInt, Default: "4"},
	)
	var got [][]string
	p.OnSettingsChanged(func(changed []string) { got = append(got, changed) })
	ctx := context.Background()
	if err := p.LoadSettings(ctx); err != nil {
		t.Fatal(err)
	}
	version := func() int64 { return p.settingsReport()["settings_version"].(int64) }

	// The same version again: nothing is fetched.
	p.refreshSettings(ctx, 1)
	if core.calls != 1 {
		t.Fatalf("refetched an unchanged version: %d calls", core.calls)
	}

	// A Live key: in effect at once, and the plugin reports the new version.
	// The heartbeat's reply is what starts it.
	core.set(2, "TRIES", "8")
	p.handleReply(ctx, heartbeatReply{SettingsVersion: 2})
	if p.SettingInt("TRIES") != 8 || version() != 2 {
		t.Fatalf("live change: TRIES=%d version %d", p.SettingInt("TRIES"), version())
	}
	if len(got) != 1 || got[0][0] != "TRIES" {
		t.Fatalf("hook: %v", got)
	}

	// A startup-only key: the value is fetched, but the plugin stays behind
	// until it restarts — and stays behind after later live changes too.
	core.set(3, "POOL", "9")
	p.refreshSettings(ctx, 3)
	if p.SettingInt("POOL") != 9 || version() != 2 {
		t.Fatalf("startup-only change: POOL=%d version %d", p.SettingInt("POOL"), version())
	}
	core.set(4, "TRIES", "6")
	p.refreshSettings(ctx, 4)
	if p.SettingInt("TRIES") != 6 || version() != 2 {
		t.Fatalf("live change while behind: TRIES=%d version %d", p.SettingInt("TRIES"), version())
	}

	// A failed fetch keeps the old values and is tried again only for a
	// newer version, not on every heartbeat.
	core.mu.Lock()
	core.fail = true
	core.mu.Unlock()
	core.set(5, "TRIES", "7")
	before := core.calls
	p.refreshSettings(ctx, 5)
	p.refreshSettings(ctx, 5)
	if core.calls != before+1 || p.SettingInt("TRIES") != 6 {
		t.Fatalf("failed fetch: %d calls, TRIES=%d", core.calls-before, p.SettingInt("TRIES"))
	}
	core.mu.Lock()
	core.fail = false
	core.mu.Unlock()
	core.set(6)
	p.refreshSettings(ctx, 6)
	if p.SettingInt("TRIES") != 7 {
		t.Fatalf("after recovery: TRIES=%d", p.SettingInt("TRIES"))
	}
}

func TestSettingsNotLoadedAreNotRefreshed(t *testing.T) {
	core := &liveCore{values: map[string]string{}, version: 3}
	srv := core.server(t)
	p := New(Config{Name: "identity", CoreURL: srv.URL, APIKey: "k"})
	p.DeclareSettings(Setting{Key: "TRIES", Type: SettingInt, Live: true})
	p.refreshSettings(context.Background(), 3)
	if core.calls != 0 {
		t.Fatal("fetched settings the plugin never loaded")
	}
}
