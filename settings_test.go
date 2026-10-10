package plugin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func settingsCore(t *testing.T, status int, body string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_core/config/settings" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func settingsPlugin(coreURL string, env map[string]string) *Plugin {
	p := New(Config{Name: "schoolyze", CoreURL: coreURL, APIKey: "k"})
	p.settings.getenv = func(k string) string { return env[k] }
	p.DeclareSettings(
		Setting{Key: "PDF_MAX_CONCURRENT", Type: SettingInt, Default: "3"},
		Setting{Key: "LEDGER_DRAIN_INTERVAL", Type: SettingDuration, Default: "30s"},
		Setting{Key: "PUSH_ON", Type: SettingBool, Default: "false"},
		Setting{Key: "PUBLIC_BASE_URL", Type: SettingURL},
		Setting{Key: "PAYMENT_CRED_KEY", Secret: true},
	)
	return p
}

func TestSettingPrecedence(t *testing.T) {
	core := settingsCore(t, http.StatusOK, `{"values":{"PDF_MAX_CONCURRENT":"5","PUBLIC_BASE_URL":"https://dash.example","PAYMENT_CRED_KEY":"from-core"},"version":7}`)
	p := settingsPlugin(core.URL, map[string]string{"PUBLIC_BASE_URL": "https://env.example", "PAYMENT_CRED_KEY": ""})
	if err := p.LoadSettings(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := p.SettingInt("PDF_MAX_CONCURRENT"); got != 5 {
		t.Errorf("dashboard value: %d", got)
	}
	if got := p.SettingValue("PUBLIC_BASE_URL"); got != "https://env.example" {
		t.Errorf("environment must win: %q", got)
	}
	if got := p.SettingDuration("LEDGER_DRAIN_INTERVAL"); got != 30*time.Second {
		t.Errorf("default: %v", got)
	}
	if p.SettingBool("PUSH_ON") {
		t.Error("bool default")
	}
	// A secret Core sent is used: Core sends secrets only to a plugin's own
	// key, so that it arrived is the check.
	if got := p.SettingValue("PAYMENT_CRED_KEY"); got != "from-core" {
		t.Errorf("secret from Core: %q", got)
	}
}

func TestBadEnvironmentValueFallsToDefault(t *testing.T) {
	core := settingsCore(t, http.StatusOK, `{"values":{},"version":0}`)
	p := settingsPlugin(core.URL, map[string]string{"PDF_MAX_CONCURRENT": "lots", "LEDGER_DRAIN_INTERVAL": "soon"})
	p.LoadSettings(context.Background())
	if got := p.SettingInt("PDF_MAX_CONCURRENT"); got != 3 {
		t.Errorf("int: %d", got)
	}
	if got := p.SettingDuration("LEDGER_DRAIN_INTERVAL"); got != 30*time.Second {
		t.Errorf("duration: %v", got)
	}
}

func TestOlderCoreMeansEnvironmentAndDefaults(t *testing.T) {
	core := settingsCore(t, http.StatusNotFound, `404 page not found`)
	p := settingsPlugin(core.URL, nil)
	if err := p.LoadSettings(context.Background()); err != nil {
		t.Fatalf("an older Core must not stop the plugin: %v", err)
	}
	if got := p.SettingInt("PDF_MAX_CONCURRENT"); got != 3 {
		t.Errorf("%d", got)
	}
	if r := p.settingsReport(); r["settings_loaded"] != false {
		t.Errorf("reported loaded from a Core that has no settings: %v", r)
	}
}

func TestRefusedSettingsIsAnError(t *testing.T) {
	// A wrong key will not fix itself; waiting forever would hide it.
	core := settingsCore(t, http.StatusUnauthorized, `{"error":"invalid api key"}`)
	p := settingsPlugin(core.URL, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.LoadSettings(ctx); err == nil {
		t.Fatal("a refused request was not an error")
	}
}

func TestLoadSettingsWaitsForCore(t *testing.T) {
	core := settingsCore(t, http.StatusServiceUnavailable, `{"error":"store unavailable"}`)
	p := settingsPlugin(core.URL, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := p.LoadSettings(ctx); err == nil {
		t.Fatal("gave up on Core without waiting, or started on defaults")
	}
}

func TestSettingsInManifestAndHeartbeat(t *testing.T) {
	core := settingsCore(t, http.StatusOK, `{"values":{"PDF_MAX_CONCURRENT":"5"},"version":7}`)
	p := settingsPlugin(core.URL, map[string]string{"PUBLIC_BASE_URL": "https://env.example"})
	p.LoadSettings(context.Background())

	b, _ := json.Marshal(p.buildManifest())
	var m struct {
		Settings []Setting `json:"settings"`
	}
	json.Unmarshal(b, &m)
	if len(m.Settings) != 5 || m.Settings[0].Key != "PDF_MAX_CONCURRENT" || m.Settings[0].Default != "3" {
		t.Fatalf("manifest settings: %+v", m.Settings)
	}

	r := p.settingsReport()
	env, _ := r["settings_from_env"].([]string)
	if r["settings_loaded"] != true || r["settings_version"] != int64(7) || len(env) != 1 || env[0] != "PUBLIC_BASE_URL" {
		t.Fatalf("heartbeat report: %v", r)
	}
}

func TestNoSettingsDeclaredSendsTheOldManifest(t *testing.T) {
	p := New(Config{Name: "x"})
	if _, has := p.buildManifest()["settings"]; has {
		t.Error("manifest grew a settings field for a plugin with none")
	}
	if p.settingsReport() != nil {
		t.Error("heartbeat reports settings for a plugin with none")
	}
}

func TestWithheldSecretsFallToTheEnvironment(t *testing.T) {
	core := settingsCore(t, http.StatusOK, `{"values":{"PDF_MAX_CONCURRENT":"5"},"version":3,"secrets_withheld":1}`)
	p := settingsPlugin(core.URL, map[string]string{"PAYMENT_CRED_KEY": "from-env"})
	if err := p.LoadSettings(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := p.SettingValue("PAYMENT_CRED_KEY"); got != "from-env" {
		t.Errorf("withheld secret: %q", got)
	}
}

func TestSetOnceInManifest(t *testing.T) {
	p := New(Config{Name: "x"})
	p.DeclareSettings(Setting{Key: "PAYMENT_CRED_KEY", Secret: true, SetOnce: true})
	b, _ := json.Marshal(p.buildManifest()["settings"])
	if !strings.Contains(string(b), `"set_once":true`) || !strings.Contains(string(b), `"secret":true`) {
		t.Fatalf("%s", b)
	}
}
