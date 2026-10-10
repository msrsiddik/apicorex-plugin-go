package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Settings an operator can set from Core's gateway dashboard instead of the
// environment. The plugin declares them; Core renders the form from the
// declaration and validates against it; the plugin loads the values once at
// startup. Wire format: PLUGIN_GUIDE.md, "Settings from the dashboard".
//
// Precedence for every key: a non-empty environment variable, then the value
// from the dashboard, then the declared default. The environment stays the way
// back, as it does for the database connection.

// Setting declares one value.
type Setting struct {
	// Key is the environment variable the plugin already reads.
	Key         string   `json:"key"`
	Type        string   `json:"type"`
	Default     string   `json:"default,omitempty"`
	Description string   `json:"description,omitempty"`
	Enum        []string `json:"enum,omitempty"`
	// Secret settings are sealed in Core and sent only when the plugin
	// authenticates with its own key (CORE_API_KEY); with the shared key Core
	// withholds them and they come from the environment as before.
	Secret bool `json:"secret,omitempty"`
	// SetOnce marks a value data depends on — an encryption or signing key.
	// The dashboard asks for an explicit confirmation before replacing or
	// clearing one that is set.
	SetOnce bool `json:"set_once,omitempty"`
}

// Setting types, as Core validates them.
const (
	SettingString   = "string"
	SettingInt      = "int"
	SettingBool     = "bool"
	SettingDuration = "duration"
	SettingTime     = "time" // HH:MM
	SettingURL      = "url"
	SettingEnum     = "enum"
)

// settingsState is what LoadSettings learned. Its own lock: getters run on
// request goroutines while the heartbeat reads it.
type settingsState struct {
	mu       sync.Mutex
	declared []Setting
	values   map[string]string
	version  int64
	loaded   bool
	noticed  int64
	warned   map[string]bool
	getenv   func(string) string
}

// DeclareSettings adds settings to the manifest. Call before LoadSettings.
func (p *Plugin) DeclareSettings(s ...Setting) {
	p.settings.mu.Lock()
	defer p.settings.mu.Unlock()
	p.settings.declared = append(p.settings.declared, s...)
}

// DeclaredSettings returns what the plugin declared, for tests that pin it.
func (p *Plugin) DeclaredSettings() []Setting {
	p.settings.mu.Lock()
	defer p.settings.mu.Unlock()
	return append([]Setting(nil), p.settings.declared...)
}

// LoadSettings fetches the values set on the dashboard. Call it after
// DeclareSettings and before reading any setting — at startup, beside
// pgdb.Open.
//
// It waits, retrying with backoff, while Core is unreachable: starting on
// defaults instead would run a plugin that quietly differs from what the
// dashboard says. A Core too old to have settings (404) is not an error —
// the plugin runs on its environment and defaults, as it always did.
func (p *Plugin) LoadSettings(ctx context.Context) error {
	backoff := time.Second
	for attempt := 1; ; attempt++ {
		values, version, withheld, err := p.fetchSettings(ctx)
		switch {
		case err == nil:
			p.settings.mu.Lock()
			p.settings.values, p.settings.version, p.settings.loaded = values, version, true
			p.settings.mu.Unlock()
			log.Printf("[plugin] %s settings loaded (version %d, %d set on the dashboard)", p.cfg.Name, version, len(values))
			if withheld > 0 {
				// Not an error — the environment still supplies them — but
				// the dashboard's values are not in effect, and only a key of
				// this plugin's own fixes that.
				log.Printf("[plugin] %s: Core withheld %d secret setting(s) because this plugin uses the shared key; give it its own (CORE_API_KEY)", p.cfg.Name, withheld)
			}
			return nil
		case errors.Is(err, errSettingsUnsupported):
			log.Printf("[plugin] %s: Core has no settings endpoint; using the environment and defaults", p.cfg.Name)
			return nil
		case errors.Is(err, errSettingsRefused):
			return err
		}
		if attempt <= 3 || attempt%5 == 0 {
			log.Printf("[plugin] %s waiting for settings from Core (attempt %d): %v", p.cfg.Name, attempt, err)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("settings: %w", errors.Join(ctx.Err(), err))
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

var (
	errSettingsUnsupported = errors.New("core has no settings endpoint")
	errSettingsRefused     = errors.New("core refused the settings request")
)

func (p *Plugin) fetchSettings(ctx context.Context) (map[string]string, int64, int, error) {
	body, _ := json.Marshal(map[string]string{"api_key": p.cfg.APIKey, "plugin": p.cfg.Name})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.CoreURL+"/_core/config/settings", bytes.NewReader(body))
	if err != nil {
		return nil, 0, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, 0, 0, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, 0, 0, errSettingsUnsupported
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusBadRequest:
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, 0, 0, fmt.Errorf("%w (%d): %s", errSettingsRefused, resp.StatusCode, strings.TrimSpace(string(b)))
	case resp.StatusCode != http.StatusOK:
		return nil, 0, 0, fmt.Errorf("core answered %d", resp.StatusCode)
	}
	var r struct {
		Values   map[string]string `json:"values"`
		Version  int64             `json:"version"`
		Withheld int               `json:"secrets_withheld"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, 0, 0, fmt.Errorf("decode settings: %w", err)
	}
	if r.Values == nil {
		r.Values = map[string]string{}
	}
	return r.Values, r.Version, r.Withheld, nil
}

func (p *Plugin) env(key string) string {
	if p.settings.getenv != nil {
		return p.settings.getenv(key)
	}
	return os.Getenv(key)
}

// SettingValue returns a setting by the precedence above. A key that was not
// declared reads only the environment, and says so once in the log — it is
// almost always a typo, and a silent "" would hide it.
func (p *Plugin) SettingValue(key string) string {
	if v := p.env(key); v != "" {
		return v
	}
	p.settings.mu.Lock()
	defer p.settings.mu.Unlock()
	for _, d := range p.settings.declared {
		if d.Key != key {
			continue
		}
		// A secret is in values only if Core sent it, which it does only to
		// this plugin's own key.
		if v, ok := p.settings.values[key]; ok && v != "" {
			return v
		}
		return d.Default
	}
	if p.settings.warned == nil {
		p.settings.warned = map[string]bool{}
	}
	if !p.settings.warned[key] {
		p.settings.warned[key] = true
		log.Printf("[plugin] %s read setting %s, which it does not declare", p.cfg.Name, key)
	}
	return ""
}

// SettingInt returns an int setting. A value that does not parse — only an
// environment variable can be one, the dashboard validates — logs and falls
// back to the declared default.
func (p *Plugin) SettingInt(key string) int {
	v := p.SettingValue(key)
	n, err := strconv.Atoi(v)
	if err != nil {
		d := p.settingDefault(key)
		log.Printf("[plugin] %s=%q is not a whole number; using %q", key, v, d)
		n, _ = strconv.Atoi(d)
	}
	return n
}

// SettingBool returns a bool setting ("true" is true; anything else false).
func (p *Plugin) SettingBool(key string) bool { return p.SettingValue(key) == "true" }

// SettingDuration returns a duration setting, falling back to the declared
// default on a value that does not parse.
func (p *Plugin) SettingDuration(key string) time.Duration {
	v := p.SettingValue(key)
	d, err := time.ParseDuration(v)
	if err != nil {
		def := p.settingDefault(key)
		log.Printf("[plugin] %s=%q is not a duration; using %q", key, v, def)
		d, _ = time.ParseDuration(def)
	}
	return d
}

func (p *Plugin) settingDefault(key string) string {
	p.settings.mu.Lock()
	defer p.settings.mu.Unlock()
	for _, d := range p.settings.declared {
		if d.Key == key {
			return d.Default
		}
	}
	return ""
}

// settingsReport is what the heartbeat says about settings; nil when the
// plugin declares none.
func (p *Plugin) settingsReport() map[string]any {
	p.settings.mu.Lock()
	defer p.settings.mu.Unlock()
	if len(p.settings.declared) == 0 {
		return nil
	}
	fromEnv := []string{}
	for _, d := range p.settings.declared {
		if p.envLocked(d.Key) != "" {
			fromEnv = append(fromEnv, d.Key)
		}
	}
	return map[string]any{
		"settings_loaded":   p.settings.loaded,
		"settings_version":  p.settings.version,
		"settings_from_env": fromEnv,
	}
}

func (p *Plugin) envLocked(key string) string {
	if p.settings.getenv != nil {
		return p.settings.getenv(key)
	}
	return os.Getenv(key)
}

// noticeSettingsVersion logs, once per version, that settings changed on the
// dashboard and apply at the next start.
func (p *Plugin) noticeSettingsVersion(v int64) {
	p.settings.mu.Lock()
	defer p.settings.mu.Unlock()
	if !p.settings.loaded || v == 0 || v == p.settings.version || v == p.settings.noticed {
		return
	}
	p.settings.noticed = v
	log.Printf("[plugin] %s settings changed on the dashboard (version %d, running %d); they apply at the next start", p.cfg.Name, v, p.settings.version)
}
