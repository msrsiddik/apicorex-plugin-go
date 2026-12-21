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

	// Min and Max bound an int or duration setting, inclusive, written like
	// the value ("3", "5m"). Core refuses a dashboard value outside them; an
	// environment value outside them is clamped here, with a log line. They
	// live in the plugin's code so nobody — the owner included — sets OTP
	// tries to 1000 from a screen.
	Min string `json:"min,omitempty"`
	Max string `json:"max,omitempty"`
	// Allowed lists what a string setting may hold; each item of a
	// comma-separated value is checked. An environment value with an item
	// outside it falls back to the default.
	Allowed []string `json:"allowed,omitempty"`
	// Unit names what a number counts ("tries", "seconds"), for the dashboard.
	Unit string `json:"unit,omitempty"`
	// Risk SettingRiskSecurity marks a setting a change to which can weaken
	// security: on the dashboard such a change waits for a second admin.
	// Safer says which way is safe (SaferLower, SaferHigher; for a bool, true
	// is higher) so only a change the other way waits; empty, every change
	// waits.
	Risk  string `json:"risk,omitempty"`
	Safer string `json:"safer,omitempty"`

	// Live says the plugin reads this setting where it uses it (SettingInt
	// and friends on each use, or an OnSettingsChanged hook), so a change on
	// the dashboard applies within a heartbeat, without a restart. A change
	// to a setting not marked Live is fetched too, but the plugin keeps
	// reporting its old version — the dashboard's "restart to apply" — until
	// it restarts.
	Live bool `json:"live,omitempty"`
}

// Setting risk and direction.
const (
	SettingRiskSecurity = "security"
	SaferLower          = "lower"
	SaferHigher         = "higher"
)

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
	warned   map[string]bool
	getenv   func(string) string
	// fetched is the newest version fetched, which is ahead of version while
	// a change waits for a restart; failed the version whose fetch last
	// failed, so that is logged once.
	fetched int64
	failed  int64
	// stale: a setting read only at startup changed since this start.
	stale bool
	hooks []func(changed []string)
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
			p.settings.fetched = version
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
		// The dashboard's values are checked by Core; the environment's
		// only here.
		if d := p.declaration(key); len(d.Allowed) > 0 && !allowedValue(d.Allowed, v) {
			p.warnOnce(key+"!"+v, "[plugin] %s=%q is not one of %s; using %q", key, v, strings.Join(d.Allowed, ", "), d.Default)
			return d.Default
		}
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
	decl := p.declaration(key)
	if lo, err := strconv.Atoi(decl.Min); err == nil && n < lo {
		p.warnOnce(key+"<"+v, "[plugin] %s=%d is below its minimum %d; using %d", key, n, lo, lo)
		n = lo
	}
	if hi, err := strconv.Atoi(decl.Max); err == nil && n > hi {
		p.warnOnce(key+">"+v, "[plugin] %s=%d is above its maximum %d; using %d", key, n, hi, hi)
		n = hi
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
	decl := p.declaration(key)
	if lo, err := time.ParseDuration(decl.Min); err == nil && d < lo {
		p.warnOnce(key+"<"+v, "[plugin] %s=%s is below its minimum %s; using %s", key, d, lo, lo)
		d = lo
	}
	if hi, err := time.ParseDuration(decl.Max); err == nil && d > hi {
		p.warnOnce(key+">"+v, "[plugin] %s=%s is above its maximum %s; using %s", key, d, hi, hi)
		d = hi
	}
	return d
}

// declaration returns key's declaration (zero when undeclared).
func (p *Plugin) declaration(key string) Setting {
	p.settings.mu.Lock()
	defer p.settings.mu.Unlock()
	for _, d := range p.settings.declared {
		if d.Key == key {
			return d
		}
	}
	return Setting{}
}

// warnOnce logs format once per id: a getter runs on every use, and one bad
// environment value must not flood the log.
func (p *Plugin) warnOnce(id, format string, args ...any) {
	p.settings.mu.Lock()
	if p.settings.warned == nil {
		p.settings.warned = map[string]bool{}
	}
	seen := p.settings.warned[id]
	p.settings.warned[id] = true
	p.settings.mu.Unlock()
	if !seen {
		log.Printf(format, args...)
	}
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

func allowedValue(allowed []string, v string) bool {
	for _, item := range strings.Split(v, ",") {
		item = strings.TrimSpace(item)
		ok := false
		for _, a := range allowed {
			if item == a {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// OnSettingsChanged registers fn to run after a change on the dashboard was
// fetched, with the keys whose value changed — for a Live setting the plugin
// keeps in a structure of its own (a rate limiter, a pool size). It runs on
// the heartbeat goroutine: keep it quick.
func (p *Plugin) OnSettingsChanged(fn func(changed []string)) {
	p.settings.mu.Lock()
	defer p.settings.mu.Unlock()
	p.settings.hooks = append(p.settings.hooks, fn)
}

// settingsFetchTimeout bounds one refresh; the heartbeat waits for it.
const settingsFetchTimeout = 10 * time.Second

// refreshSettings fetches the settings again when Core's heartbeat reply
// names a version newer than the one fetched. The new values are in effect
// at once for every reader; the version reported back advances only when
// each changed key is Live — otherwise the dashboard keeps saying "restart
// to apply", which is still true for the keys read at startup.
func (p *Plugin) refreshSettings(ctx context.Context, v int64) {
	p.settings.mu.Lock()
	skip := !p.settings.loaded || v == 0 || v == p.settings.fetched || v == p.settings.failed
	p.settings.mu.Unlock()
	if skip {
		return
	}
	fctx, cancel := context.WithTimeout(ctx, settingsFetchTimeout)
	values, version, _, err := p.fetchSettings(fctx)
	cancel()
	if err != nil {
		p.settings.mu.Lock()
		p.settings.failed = v
		p.settings.mu.Unlock()
		log.Printf("[plugin] %s settings changed on the dashboard (version %d) but fetching them failed: %v; retrying at the next change", p.cfg.Name, v, err)
		return
	}

	p.settings.mu.Lock()
	var changed, needRestart []string
	for _, d := range p.settings.declared {
		if p.settings.values[d.Key] == values[d.Key] {
			continue
		}
		changed = append(changed, d.Key)
		if !d.Live {
			needRestart = append(needRestart, d.Key)
		}
	}
	p.settings.values, p.settings.fetched, p.settings.failed = values, version, 0
	// Once a startup-only key changed, the plugin is behind until it
	// restarts, whatever changes after.
	if len(needRestart) > 0 {
		p.settings.stale = true
	}
	stale := p.settings.stale
	if !stale {
		p.settings.version = version
	}
	hooks := append([]func([]string){}, p.settings.hooks...)
	p.settings.mu.Unlock()

	switch {
	case len(changed) == 0:
	case !stale:
		log.Printf("[plugin] %s settings version %d applied: %s", p.cfg.Name, version, strings.Join(changed, ", "))
	default:
		log.Printf("[plugin] %s settings version %d fetched; some apply only at the next start (%s now)", p.cfg.Name, version, strings.Join(changed, ", "))
	}
	if len(changed) > 0 {
		for _, fn := range hooks {
			fn(changed)
		}
	}
}
