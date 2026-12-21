package plugin

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// Kill switches: things a platform admin can stop at once from Identity's
// console (new sign-ups, OTP sending, payments, …) and the maintenance
// banner. Identity keeps them; a plugin follows them with FollowSwitches,
// which long-polls Identity's /internal/switches, so a change reaches it
// within about a second. Wire format: Core's PLUGIN_GUIDE.md, "Kill
// switches".

// SwitchState is one switch as the plugin sees it. Paused means stopped
// (for the banner: shown).
type SwitchState struct {
	Paused    bool       `json:"paused"`
	MessageBN string     `json:"message_bn,omitempty"`
	MessageEN string     `json:"message_en,omitempty"`
	Until     *time.Time `json:"until,omitempty"`
}

// SwitchesConfig says where Identity is and what this plugin enforces.
type SwitchesConfig struct {
	// IdentityURL is Identity's base URL (IDENTITY_URL).
	IdentityURL string
	// Key is this plugin's own key, listed in Identity's PLUGIN_KEYS.
	Key string
	// Enforces names the switches this plugin acts on. The console shows a
	// switch nobody enforces as doing nothing, so name exactly those you
	// gate with PauseGate or SwitchPaused.
	Enforces []string
	// OnSignOuts, when set, is given Identity's recent mass sign-outs
	// whenever the list changes (and once at the start), so the plugin can
	// end sessions it keeps itself — sessions Identity cannot see. It must be
	// safe to run again with sign-outs it already applied: end the sessions
	// the sign-out covers that were issued before its At. An error is
	// retried, with backoff, until it succeeds.
	OnSignOuts func(ctx context.Context, signOuts []SignOut) error
}

// Mass sign-out scopes a plugin may be told of.
const (
	SignOutEveryone   = "everyone"
	SignOutTenant     = "tenant"
	SignOutAppVersion = "app_version"
)

// SignOut is one mass sign-out from Identity's console: end the sessions in
// Scope that were issued before At. TenantID and TenantSlug name the
// institution for SignOutTenant; Below is the version for SignOutAppVersion
// (sessions of apps that reported an older one, see OlderVersion).
type SignOut struct {
	ID         int64     `json:"id"`
	Scope      string    `json:"scope"`
	TenantID   string    `json:"tenant_id,omitempty"`
	TenantSlug string    `json:"tenant_slug,omitempty"`
	Below      string    `json:"below,omitempty"`
	At         time.Time `json:"at"`
}

type switchesState struct {
	mu       sync.Mutex
	version  int64
	known    bool
	state    map[string]SwitchState
	signOuts []SignOut
	// retry asks Identity again at once: the last sign-outs were not applied.
	retry bool
}

// switchWait is how long one long-poll asks Identity to hold; the client
// waits a little longer before giving up on it.
const switchWait = 25 * time.Second

// FollowSwitches follows the switches until ctx is done; run it in its own
// goroutine. Until the first answer, and while Identity cannot be reached,
// the last known state holds — nothing is paused before anything is known:
// a switch is for an emergency, and Identity being down must not stop
// features by itself.
func (p *Plugin) FollowSwitches(ctx context.Context, cfg SwitchesConfig) {
	client := &http.Client{Timeout: switchWait + 10*time.Second}
	backoff := time.Second
	failing := false
	for ctx.Err() == nil {
		err := p.pollSwitches(ctx, client, cfg)
		if err == nil {
			if failing {
				log.Printf("[plugin] %s: following kill switches again", p.cfg.Name)
			}
			failing, backoff = false, time.Second
			continue
		}
		if ctx.Err() != nil {
			return
		}
		if !failing {
			log.Printf("[plugin] %s: kill switches: %v; keeping the last known state", p.cfg.Name, err)
		}
		failing = true
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

func (p *Plugin) pollSwitches(ctx context.Context, client *http.Client, cfg SwitchesConfig) error {
	p.switches.mu.Lock()
	after := int64(-1)
	if p.switches.known && !p.switches.retry {
		after = p.switches.version
	}
	p.switches.mu.Unlock()
	q := url.Values{}
	q.Set("after", strconv.FormatInt(after, 10))
	q.Set("wait", strconv.Itoa(int(switchWait/time.Second)))
	if len(cfg.Enforces) > 0 {
		q.Set("enforces", strings.Join(cfg.Enforces, ","))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(cfg.IdentityURL, "/")+"/internal/switches?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Plugin-Key", cfg.Key)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("identity answered %d", resp.StatusCode)
	}
	var r struct {
		Version  int64                  `json:"version"`
		Switches map[string]SwitchState `json:"switches"`
		SignOuts []SignOut              `json:"signouts"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return fmt.Errorf("decode switches: %w", err)
	}
	p.switches.mu.Lock()
	changed := !p.switches.known || r.Version != p.switches.version
	apply := changed || p.switches.retry
	old := p.switches.state
	p.switches.version, p.switches.state, p.switches.known = r.Version, r.Switches, true
	p.switches.signOuts = r.SignOuts
	p.switches.mu.Unlock()
	if apply && cfg.OnSignOuts != nil {
		err := cfg.OnSignOuts(ctx, r.SignOuts)
		p.switches.mu.Lock()
		p.switches.retry = err != nil
		p.switches.mu.Unlock()
		if err != nil {
			return fmt.Errorf("apply sign-outs: %w", err)
		}
	}
	if changed {
		for k, s := range r.Switches {
			if was := old[k]; was.Paused != s.Paused {
				log.Printf("[plugin] %s: kill switch %s %s", p.cfg.Name, k, map[bool]string{true: "paused", false: "resumed"}[s.Paused])
			}
		}
	}
	return nil
}

// Switch returns a switch's state; ok is false while nothing is known yet.
// A timed pause whose end has passed reads as not paused.
func (p *Plugin) Switch(key string) (SwitchState, bool) {
	p.switches.mu.Lock()
	defer p.switches.mu.Unlock()
	s, ok := p.switches.state[key]
	if ok && s.Paused && s.Until != nil && !time.Now().Before(*s.Until) {
		s.Paused = false
	}
	return s, ok && p.switches.known
}

// SignOuts returns Identity's recent mass sign-outs as last fetched.
func (p *Plugin) SignOuts() []SignOut {
	p.switches.mu.Lock()
	defer p.switches.mu.Unlock()
	return append([]SignOut(nil), p.switches.signOuts...)
}

// OlderVersion reports whether app version v is older than than. Versions
// are dotted numbers ("1.4.2", a leading "v" allowed); anything after "+" or
// "-" is ignored, and missing parts count as 0. False when either cannot be
// read: a session that did not say its version is not "older".
func OlderVersion(v, than string) bool {
	a, okA := parseVersion(v)
	b, okB := parseVersion(than)
	if !okA || !okB {
		return false
	}
	for i := 0; i < max(len(a), len(b)); i++ {
		x, y := 0, 0
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return x < y
		}
	}
	return false
}

func parseVersion(v string) ([]int, bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "+- "); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if v == "" || len(parts) > 4 {
		return nil, false
	}
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 1_000_000 {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

// SwitchPaused reports whether key is paused now.
func (p *Plugin) SwitchPaused(key string) bool {
	s, _ := p.Switch(key)
	return s.Paused
}

// PausedResponse is the 503 PauseGate answers.
type PausedResponse struct {
	Error  string `json:"error"`
	Code   string `json:"code"`
	Switch string `json:"switch"`
}

// PauseGate refuses a route with 503 {"code":"paused"} while key is paused.
func (p *Plugin) PauseGate(key string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if p.SwitchPaused(key) {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, PausedResponse{
				Error: "paused for now; please try again later", Code: "paused", Switch: key,
			})
			return
		}
		c.Next()
	}
}
