package plugin

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
)

// Signed headers: Core signs the X-ApiCoreX-* headers it injects (ed25519),
// and tells each plugin its public keys and a mode on register and heartbeat.
// This file verifies them on every route Core proxies — Handle and Static —
// so a request sent straight to the plugin's port with hand-written headers
// is told apart from one that came through Core. Internal routes are not
// proxied by Core and are not checked here; they authenticate by caller key.
//
// The format is normative in Core's PLUGIN_GUIDE.md ("Signed headers"); Core's
// internal/headersig signs it. TestHeaderSigVector pins the two together.

// HeaderSignature carries Core's signature over the other X-ApiCoreX-* headers.
const HeaderSignature = "X-ApiCoreX-Signature"

// Header-signing modes. Core advertises one; the environment variable
// APICOREX_HEADER_SIGNING may ask for enforce whatever Core says, never for
// less than Core asks.
const (
	SigModeReport  = "report"  // verify, log failures, serve anyway
	SigModeEnforce = "enforce" // refuse what does not verify
)

// sigMaxSkew is how far a signature's time may be from this clock, either
// way. Core and its plugins share a host or a network; a minute is generous.
const sigMaxSkew = 60 * time.Second

// sigVersion is the format's first field and first signed line.
const sigVersion = "v1"

type sigKey struct {
	KID       string `json:"kid"`
	PublicKey string `json:"public_key"`
}

// sigAdvert is what Core sends in its register and heartbeat replies.
type sigAdvert struct {
	Mode string   `json:"mode"`
	Keys []sigKey `json:"keys"`
}

type sigState struct {
	mu       sync.RWMutex
	keys     map[string]ed25519.PublicKey
	coreMode string // "" until Core advertises signing

	verified    atomic.Int64
	failed      atomic.Int64
	lastFailure atomic.Value // string
	lastLogged  atomic.Int64 // unix seconds of the last failure log line

	// seen holds the nonces of signatures already accepted, until they are
	// too old to be accepted anyway: a captured request replayed straight to
	// this process is refused.
	seenMu    sync.Mutex
	seen      map[string]int64
	lastSweep int64
}

func (p *Plugin) sig() *sigState {
	p.sigOnce.Do(func() { p.sigs = &sigState{keys: map[string]ed25519.PublicKey{}, seen: map[string]int64{}} })
	return p.sigs
}

// noticeSigning takes Core's advert. A Core that sends none (an older one)
// leaves what was known before.
func (p *Plugin) noticeSigning(a *sigAdvert) {
	if a == nil {
		return
	}
	keys := map[string]ed25519.PublicKey{}
	for _, k := range a.Keys {
		raw, err := base64.RawURLEncoding.DecodeString(k.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			log.Printf("[plugin] %s ignoring a malformed signing key %q from Core", p.cfg.Name, k.KID)
			continue
		}
		keys[k.KID] = ed25519.PublicKey(raw)
	}
	mode := a.Mode
	if mode != SigModeEnforce {
		mode = SigModeReport
	}
	s := p.sig()
	s.mu.Lock()
	changed := s.coreMode != mode
	s.keys, s.coreMode = keys, mode
	s.mu.Unlock()
	if changed {
		log.Printf("[plugin] %s header signatures: Core asks for %s, running in %s", p.cfg.Name, mode, p.SigningMode())
	}
}

// SigningMode is the mode this plugin checks Core's signatures in: "enforce",
// "report", or "" when neither Core nor the environment has asked for any.
func (p *Plugin) SigningMode() string {
	s := p.sig()
	s.mu.RLock()
	core := s.coreMode
	s.mu.RUnlock()
	env := strings.ToLower(strings.TrimSpace(p.env("APICOREX_HEADER_SIGNING")))
	switch {
	case core == SigModeEnforce || env == SigModeEnforce:
		return SigModeEnforce
	case core == SigModeReport || env == SigModeReport:
		return SigModeReport
	}
	return ""
}

// signingReport is what the heartbeat tells Core, so its dashboard shows which
// plugins verify and whether any request failed to.
func (p *Plugin) signingReport() map[string]any {
	mode := p.SigningMode()
	if mode == "" {
		return nil
	}
	s := p.sig()
	r := map[string]any{"mode": mode, "verified": s.verified.Load(), "failed": s.failed.Load()}
	if v, _ := s.lastFailure.Load().(string); v != "" {
		r["last_failure"] = v
	}
	return map[string]any{"header_signing": r}
}

// verifyCore is the middleware on every proxied route.
func (p *Plugin) verifyCore(c *gin.Context) {
	mode := p.SigningMode()
	if mode == "" {
		c.Next()
		return
	}
	s := p.sig()
	err := p.verifyRequest(c.Request, time.Now())
	if err == nil {
		s.verified.Add(1)
		c.Set(coreVerifiedKey, true)
		c.Next()
		return
	}
	s.failed.Add(1)
	s.lastFailure.Store(err.Error())
	// One line per ten seconds at most: a flood of forged requests must not
	// become a flood of log lines.
	now := time.Now().Unix()
	if last := s.lastLogged.Load(); now-last >= 10 && s.lastLogged.CompareAndSwap(last, now) {
		log.Printf("[plugin] %s header signature (%s): %s %s: %v", p.cfg.Name, mode, c.Request.Method, c.Request.URL.Path, err)
	}
	if mode == SigModeEnforce {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "request did not come through ApiCoreX Core"})
		return
	}
	c.Next()
}

var errNoSigningKeys = errors.New("no signing keys from Core yet")

// coreVerifiedKey marks a request whose Core signature checked out, so its
// X-ApiCoreX-* headers are Core's.
const coreVerifiedKey = "apicorex.core_verified"

// verifyRequest checks r's signature, and on success removes any
// X-ApiCoreX-* header the signature does not cover — one added after Core
// signed is not Core's.
func (p *Plugin) verifyRequest(r *http.Request, now time.Time) error {
	raw := r.Header.Values(HeaderSignature)
	if len(raw) == 0 {
		return errors.New("missing signature")
	}
	if len(raw) > 1 {
		return errors.New("more than one signature")
	}
	f, err := parseSig(raw[0])
	if err != nil {
		return err
	}
	s := p.sig()
	s.mu.RLock()
	pub, ok := s.keys[f.kid]
	n := len(s.keys)
	s.mu.RUnlock()
	if !ok {
		if n == 0 {
			return errNoSigningKeys
		}
		return fmt.Errorf("unknown key %q", f.kid)
	}
	age := now.Unix() - f.ts
	if age > int64(sigMaxSkew/time.Second) || -age > int64(sigMaxSkew/time.Second) {
		return fmt.Errorf("signature is %ds old", age)
	}
	msg, err := sigCanonical(f, p.cfg.Name, r.Method, r.RequestURI, r.Header)
	if err != nil {
		return err
	}
	sig, err := base64.RawURLEncoding.DecodeString(f.sig)
	if err != nil || !ed25519.Verify(pub, msg, sig) {
		return errors.New("bad signature")
	}
	if !s.firstUse(f.nonce, f.ts, now.Unix()) {
		return errors.New("replayed signature")
	}
	signed := make(map[string]bool, len(f.headers))
	for _, h := range f.headers {
		signed[h] = true
	}
	for name := range r.Header {
		l := strings.ToLower(name)
		if strings.HasPrefix(l, "x-apicorex-") && l != strings.ToLower(HeaderSignature) && !signed[l] {
			r.Header.Del(name)
		}
	}
	return nil
}

// firstUse records nonce and reports whether it was new. Entries older than
// the skew window are dropped as they can no longer verify anyway.
func (s *sigState) firstUse(nonce string, ts, now int64) bool {
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	if _, dup := s.seen[nonce]; dup {
		return false
	}
	// Swept at most every ten seconds, so a busy plugin does not walk the
	// whole set on every request.
	if now-s.lastSweep >= 10 {
		s.lastSweep = now
		limit := now - 2*int64(sigMaxSkew/time.Second)
		for k, t := range s.seen {
			if t < limit {
				delete(s.seen, k)
			}
		}
	}
	s.seen[nonce] = ts
	return true
}

type sigFields struct {
	kid, nonce, sig string
	ts              int64
	headers         []string
}

func parseSig(v string) (sigFields, error) {
	parts := strings.Split(v, ";")
	if strings.TrimSpace(parts[0]) != sigVersion {
		return sigFields{}, errors.New("unknown signature version")
	}
	var f sigFields
	seen := map[string]bool{}
	for _, p := range parts[1:] {
		k, val, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok || seen[k] {
			return sigFields{}, fmt.Errorf("malformed signature field %q", p)
		}
		seen[k] = true
		switch k {
		case "kid":
			f.kid = val
		case "ts":
			ts, err := strconv.ParseInt(val, 10, 64)
			if err != nil {
				return sigFields{}, errors.New("bad signature ts")
			}
			f.ts = ts
		case "nonce":
			f.nonce = val
		case "h":
			if val != "" {
				f.headers = strings.Split(val, ",")
			}
		case "sig":
			f.sig = val
		}
	}
	if f.kid == "" || f.ts == 0 || f.nonce == "" || f.sig == "" || !seen["h"] {
		return sigFields{}, errors.New("signature is missing a field")
	}
	return f, nil
}

// sigCanonical must build exactly what Core's headersig.Canonical builds.
func sigCanonical(f sigFields, audience, method, requestURI string, h http.Header) ([]byte, error) {
	if !sort.StringsAreSorted(f.headers) {
		return nil, errors.New("signed header names not sorted")
	}
	var b strings.Builder
	for _, line := range []string{sigVersion, f.kid, strconv.FormatInt(f.ts, 10), f.nonce, audience, method, requestURI} {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	for i, name := range f.headers {
		if i > 0 && f.headers[i-1] == name {
			return nil, errors.New("signed header named twice")
		}
		if !strings.HasPrefix(name, "x-apicorex-") {
			return nil, fmt.Errorf("signed header %q is not Core's", name)
		}
		vals := h.Values(name)
		if len(vals) != 1 {
			return nil, fmt.Errorf("signed header %s appears %d times", name, len(vals))
		}
		b.WriteString(name)
		b.WriteByte(':')
		b.WriteString(sigValue(vals[0]))
		b.WriteByte('\n')
	}
	return []byte(b.String()), nil
}

var sigNewlines = strings.NewReplacer("\r", " ", "\n", " ")

func sigValue(v string) string { return strings.Trim(sigNewlines.Replace(v), " \t") }
