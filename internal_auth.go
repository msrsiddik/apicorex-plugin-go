package plugin

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
)

// Internal routes with named callers.
//
// Internal registers a route Core never proxies, and leaves authentication to
// the handler — which, across the suite, meant comparing X-Plugin-Key with the
// one shared PLUGIN_API_KEY: whoever held it could call every plugin's
// internal routes as anybody. InternalFrom names who may call a route and
// checks it before the handler runs:
//
//   - "core" is Core itself, proven by its header signature (headersig.go)
//     over the request and a hash of its body — no key to hand out;
//   - any other name is a plugin, proven by X-Plugin-Key matching that
//     plugin's key in this plugin's PLUGIN_KEYS setting ("name=key" pairs).
//
// The shared key is still accepted while Core's "accept shared key" switch is
// on (its dashboard, API keys), so the suite can move over one caller at a
// time; every use is counted and reported, and turning the switch off refuses
// it here too. APICOREX_ACCEPT_SHARED_KEY=false refuses it whatever Core says.

// CallerCore names Core in a route's callers.
const CallerCore = "core"

// CallerAnyPlugin in a route's callers admits any plugin that has a key in
// PLUGIN_KEYS (not Core): the list of keys is then the list of who may call.
const CallerAnyPlugin = "*"

// HeaderContentSHA256 carries the hex sha256 of the body of a request Core
// signs for an internal route, so the signature covers the body too.
const HeaderContentSHA256 = "X-ApiCoreX-Content-SHA256"

// maxSignedBody bounds the body read to check its hash. Core's internal calls
// carry a token or a hostname; anything near this is not one of them.
const maxSignedBody = 1 << 20

const callerKey = "apicorex.caller"

// Caller is who called an InternalFrom route: "core", a plugin's name, or ""
// for the shared key.
func Caller(c *gin.Context) string { return c.GetString(callerKey) }

// CallerAuthenticated reports whether InternalFrom has already authenticated
// this request's caller — so a handler that also checks a key itself (for
// callers that reach it some other way) can stand aside.
func CallerAuthenticated(c *gin.Context) bool {
	_, ok := c.Get(callerKey)
	return ok
}

type internalState struct {
	// coreAcceptsShared is Core's switch, as last advertised; nil until Core
	// says anything (an older Core), which keeps accepting as before.
	coreAcceptsShared atomic.Pointer[bool]

	mu     sync.Mutex
	counts map[string]int64 // by caller; "shared" and "refused" included

	keysRaw string
	keys    map[string]string // name -> key, parsed from keysRaw
}

func (p *Plugin) internal() *internalState {
	p.internalOnce.Do(func() { p.internals = &internalState{counts: map[string]int64{}} })
	return p.internals
}

func (s *internalState) count(who string) {
	s.mu.Lock()
	s.counts[who]++
	s.mu.Unlock()
}

// InternalFrom registers an internal route only callers may call. Like
// Internal it is not in the manifest, and Core never proxies it.
func (p *Plugin) InternalFrom(method, path string, callers []string, h gin.HandlerFunc) {
	allowed := map[string]bool{}
	for _, c := range callers {
		allowed[c] = true
	}
	p.engine.Handle(method, path, func(c *gin.Context) {
		who, shared, err := p.authenticateCaller(c.Request, allowed[CallerCore])
		st := p.internal()
		switch {
		case err != nil:
			st.count("refused")
			p.logRefusal(c, err)
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
			return
		case shared:
			st.count("shared")
		case !allowed[who] && !(allowed[CallerAnyPlugin] && who != CallerCore):
			st.count("refused")
			p.logRefusal(c, errors.New(who+" may not call this route"))
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": who + " may not call this route"})
			return
		default:
			st.count(who)
		}
		c.Set(callerKey, who)
		h(c)
	})
}

var internalRefusalLogged atomic.Int64

func (p *Plugin) logRefusal(c *gin.Context, err error) {
	now := time.Now().Unix()
	if last := internalRefusalLogged.Load(); now-last >= 10 && internalRefusalLogged.CompareAndSwap(last, now) {
		log.Printf("[plugin] %s internal %s %s refused: %v", p.cfg.Name, c.Request.Method, c.Request.URL.Path, err)
	}
}

// authenticateCaller works out who sent r. shared reports the shared key,
// which names nobody.
func (p *Plugin) authenticateCaller(r *http.Request, coreAllowed bool) (who string, shared bool, err error) {
	if r.Header.Get(HeaderSignature) != "" {
		if !coreAllowed {
			return "", false, errors.New("core may not call this route")
		}
		if err := p.verifyCoreCall(r); err != nil {
			return "", false, err
		}
		return CallerCore, false, nil
	}
	got := []byte(r.Header.Get("X-Plugin-Key"))
	if len(got) == 0 {
		return "", false, errors.New("a caller key (X-Plugin-Key) or Core's signature is required")
	}
	// Every key is compared, match or not, so the time taken does not say
	// which caller's key was nearly right.
	found := ""
	for name, key := range p.callerKeys() {
		if subtle.ConstantTimeCompare(got, []byte(key)) == 1 {
			found = name
		}
	}
	if found != "" {
		return found, false, nil
	}
	if sk := p.env("PLUGIN_API_KEY"); sk != "" && subtle.ConstantTimeCompare(got, []byte(sk)) == 1 {
		if !p.AcceptsSharedKey() {
			return "", false, errors.New("the shared PLUGIN_API_KEY is no longer accepted; this caller needs a key of its own in PLUGIN_KEYS")
		}
		return "", true, nil
	}
	return "", false, errors.New("unknown caller key")
}

// verifyCoreCall checks Core's signature on an internal call, and that the
// signed body hash matches the body.
func (p *Plugin) verifyCoreCall(r *http.Request) error {
	if err := p.verifyRequest(r, time.Now()); err != nil {
		return err
	}
	want := r.Header.Get(HeaderContentSHA256)
	if want == "" {
		return errors.New("core's signature does not cover the body")
	}
	var body []byte
	if r.Body != nil {
		b, err := io.ReadAll(io.LimitReader(r.Body, maxSignedBody+1))
		if err != nil {
			return errors.New("reading the body")
		}
		if len(b) > maxSignedBody {
			return errors.New("body too large for a signed internal call")
		}
		body = b
		r.Body = io.NopCloser(bytes.NewReader(b))
	}
	sum := sha256.Sum256(body)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(strings.ToLower(want))) != 1 {
		return errors.New("body does not match core's signature")
	}
	return nil
}

// callerKeys parses PLUGIN_KEYS ("name=key" pairs, comma- or newline-
// separated), again only when the setting has changed.
func (p *Plugin) callerKeys() map[string]string {
	raw := p.SettingValue("PLUGIN_KEYS")
	st := p.internal()
	st.mu.Lock()
	defer st.mu.Unlock()
	if raw == st.keysRaw && st.keys != nil {
		return st.keys
	}
	keys, err := ParseCallerKeys(raw)
	if err != nil {
		log.Printf("[plugin] %s PLUGIN_KEYS: %v", p.cfg.Name, err)
	}
	st.keysRaw, st.keys = raw, keys
	return keys
}

// CallerKeysSetting is the PLUGIN_KEYS setting InternalFrom reads; declare
// it with DeclareSettings so it can be set from Core's dashboard.
func CallerKeysSetting() Setting {
	return Setting{Key: "PLUGIN_KEYS", Secret: true,
		Description: "Keys of the plugins that may call this one's internal routes: name=key pairs, comma-separated, each key 16+ random characters. The caller holds the same key in its own setting. Core needs none: it proves itself by signature."}
}

// ParseCallerKeys reads "name=key" pairs separated by commas or newlines.
// A key shorter than 16 characters, a repeated name, or the name "core" is
// left out and reported: a short key is guessable, and Core proves itself by
// signature, never by key.
func ParseCallerKeys(raw string) (map[string]string, error) {
	keys := map[string]string{}
	var problems []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' }) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, key, ok := strings.Cut(part, "=")
		name, key = strings.TrimSpace(name), strings.TrimSpace(key)
		switch {
		case !ok || name == "":
			problems = append(problems, "an entry without name=key")
		case name == CallerCore:
			problems = append(problems, `"core" cannot have a key`)
		case len(key) < 16:
			problems = append(problems, name+"'s key is shorter than 16 characters")
		case keys[name] != "":
			problems = append(problems, name+" is listed twice")
		default:
			keys[name] = key
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return keys, errors.New(strings.Join(problems, "; "))
	}
	return keys, nil
}

// AcceptsSharedKey reports whether the shared PLUGIN_API_KEY is accepted on
// InternalFrom routes: while Core's switch allows it, and the environment
// does not refuse it.
func (p *Plugin) AcceptsSharedKey() bool {
	if strings.EqualFold(strings.TrimSpace(p.env("APICOREX_ACCEPT_SHARED_KEY")), "false") {
		return false
	}
	if v := p.internal().coreAcceptsShared.Load(); v != nil {
		return *v
	}
	return true
}

func (p *Plugin) noticeAcceptShared(v *bool) {
	if v == nil {
		return
	}
	old := p.internal().coreAcceptsShared.Swap(v)
	if old == nil || *old != *v {
		log.Printf("[plugin] %s shared PLUGIN_API_KEY on internal routes: Core says accept=%v, accepting=%v", p.cfg.Name, *v, p.AcceptsSharedKey())
	}
}

// internalReport tells Core who has called this plugin's internal routes
// since it started, so the dashboard can show who still uses the shared key.
func (p *Plugin) internalReport() map[string]any {
	st := p.internal()
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.counts) == 0 {
		return nil
	}
	out := make(map[string]int64, len(st.counts))
	for k, v := range st.counts {
		out[k] = v
	}
	return map[string]any{"internal_calls": out}
}
