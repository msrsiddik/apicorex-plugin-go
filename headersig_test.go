package plugin

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// vectorKey is the key Core's internal/headersig TestVector signs with.
func vectorKey() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func advertFor(mode string, privs ...ed25519.PrivateKey) *sigAdvert {
	a := &sigAdvert{Mode: mode}
	for _, k := range privs {
		pub := k.Public().(ed25519.PublicKey)
		a.Keys = append(a.Keys, sigKey{KID: kidOf(pub), PublicKey: base64.RawURLEncoding.EncodeToString(pub)})
	}
	return a
}

// kidOf mirrors Core's KeyID; only tests need it here, the kid comes from Core.
func kidOf(pub ed25519.PublicKey) string {
	if string(pub) == string(vectorKey().Public().(ed25519.PublicKey)) {
		return "65b60673d6ed884b"
	}
	return base64.RawURLEncoding.EncodeToString(pub[:6])
}

// coreSign signs r as Core would, for audience.
func coreSign(t *testing.T, priv ed25519.PrivateKey, r *http.Request, audience string, ts time.Time) {
	t.Helper()
	var names []string
	for n := range r.Header {
		l := strings.ToLower(n)
		if strings.HasPrefix(l, "x-apicorex-") && l != "x-apicorex-signature" {
			names = append(names, l)
		}
	}
	sort.Strings(names)
	nonce := make([]byte, 16)
	rand.Read(nonce)
	f := sigFields{kid: kidOf(priv.Public().(ed25519.PublicKey)), ts: ts.Unix(),
		nonce: base64.RawURLEncoding.EncodeToString(nonce), headers: names}
	msg, err := sigCanonical(f, audience, r.Method, r.RequestURI, r.Header)
	if err != nil {
		t.Fatal(err)
	}
	f.sig = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, msg))
	r.Header.Set(HeaderSignature, "v1;kid="+f.kid+";ts="+strconv.FormatInt(f.ts, 10)+";nonce="+f.nonce+
		";h="+strings.Join(names, ",")+";sig="+f.sig)
}

func sigPlugin(env map[string]string) *Plugin {
	p := New(Config{Name: "schoolyze"})
	p.settings.getenv = func(k string) string { return env[k] }
	return p
}

// TestHeaderSigVector checks the header Core's TestVector produces. If this
// fails, Core and plugins disagree on the format and enforce mode refuses
// every request.
func TestHeaderSigVector(t *testing.T) {
	p := sigPlugin(nil)
	p.noticeSigning(advertFor("enforce", vectorKey()))
	r := httptest.NewRequest(http.MethodGet, "/students?page=2", nil)
	r.Header.Set("X-ApiCoreX-Tenant-ID", "t1")
	r.Header.Set("X-ApiCoreX-User-ID", "u1")
	r.Header.Set(HeaderSignature, "v1;kid=65b60673d6ed884b;ts=1797700000;nonce=AAAAAAAAAAAAAAAAAAAAAA;h=x-apicorex-tenant-id,x-apicorex-user-id;"+
		"sig=NFi3VuhxKKb1k0ONtcGn-0AZyhk_kYfvkIEZw_Cgmdto52tF7547UydY0Pp4eSlSNYzHx_XLutHuBG93vIqXDA")
	if err := p.verifyRequest(r, time.Unix(1797700000, 0)); err != nil {
		t.Fatalf("Core's vector does not verify: %v", err)
	}
}

func signedRequest(t *testing.T, priv ed25519.PrivateKey, now time.Time) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/students/7?x=1", nil)
	r.Header.Set("X-ApiCoreX-Tenant-ID", "t1")
	r.Header.Set("X-ApiCoreX-User-ID", "u1")
	r.Header.Set("X-ApiCoreX-User-Name", "রহিম")
	coreSign(t, priv, r, "schoolyze", now)
	return r
}

func TestVerifyRequest(t *testing.T) {
	priv := vectorKey()
	now := time.Unix(1797700000, 0)
	cases := map[string]struct {
		mutate func(r *http.Request) *http.Request
		at     time.Time
		want   string // "" = verifies
	}{
		"untouched":       {mutate: func(r *http.Request) *http.Request { return r }},
		"user changed":    {mutate: func(r *http.Request) *http.Request { r.Header.Set("X-ApiCoreX-User-ID", "admin"); return r }, want: "bad signature"},
		"tenant removed":  {mutate: func(r *http.Request) *http.Request { r.Header.Del("X-ApiCoreX-Tenant-ID"); return r }, want: "appears 0 times"},
		"tenant doubled":  {mutate: func(r *http.Request) *http.Request { r.Header.Add("X-ApiCoreX-Tenant-ID", "t2"); return r }, want: "appears 2 times"},
		"no signature":    {mutate: func(r *http.Request) *http.Request { r.Header.Del(HeaderSignature); return r }, want: "missing signature"},
		"two signatures":  {mutate: func(r *http.Request) *http.Request { r.Header.Add(HeaderSignature, "v1"); return r }, want: "more than one"},
		"other path":      {mutate: func(r *http.Request) *http.Request { r.RequestURI = "/students/8?x=1"; return r }, want: "bad signature"},
		"other query":     {mutate: func(r *http.Request) *http.Request { r.RequestURI = "/students/7?x=2"; return r }, want: "bad signature"},
		"other method":    {mutate: func(r *http.Request) *http.Request { r.Method = http.MethodDelete; return r }, want: "bad signature"},
		"61s later":       {mutate: func(r *http.Request) *http.Request { return r }, at: now.Add(61 * time.Second), want: "old"},
		"61s early":       {mutate: func(r *http.Request) *http.Request { return r }, at: now.Add(-61 * time.Second), want: "old"},
		"59s later":       {mutate: func(r *http.Request) *http.Request { return r }, at: now.Add(59 * time.Second)},
		"garbage":         {mutate: func(r *http.Request) *http.Request { r.Header.Set(HeaderSignature, "v1;kid"); return r }, want: "malformed"},
		"unknown version": {mutate: func(r *http.Request) *http.Request { r.Header.Set(HeaderSignature, "v2;kid=a"); return r }, want: "version"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p := sigPlugin(nil)
			p.noticeSigning(advertFor("enforce", priv))
			r := tc.mutate(signedRequest(t, priv, now))
			at := tc.at
			if at.IsZero() {
				at = now
			}
			err := p.verifyRequest(r, at)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("want verified, got %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestVerifyOtherAudienceAndKeys(t *testing.T) {
	now := time.Now()
	priv := vectorKey()

	acc := New(Config{Name: "accounting"})
	acc.settings.getenv = func(string) string { return "" }
	acc.noticeSigning(advertFor("enforce", priv))
	if err := acc.verifyRequest(signedRequest(t, priv, now), now); err == nil {
		t.Fatal("a request signed for schoolyze verified at accounting")
	}

	_, other, _ := ed25519.GenerateKey(rand.Reader)
	p := sigPlugin(nil)
	p.noticeSigning(advertFor("enforce", other))
	if err := p.verifyRequest(signedRequest(t, priv, now), now); err == nil || !strings.Contains(err.Error(), "unknown key") {
		t.Fatalf("signed by a key Core no longer advertises: %v", err)
	}

	fresh := sigPlugin(nil)
	if err := fresh.verifyRequest(signedRequest(t, priv, now), now); err != errNoSigningKeys {
		t.Fatalf("before Core sent keys: %v", err)
	}
}

func TestReplayRefused(t *testing.T) {
	now := time.Now()
	priv := vectorKey()
	p := sigPlugin(nil)
	p.noticeSigning(advertFor("enforce", priv))
	r := signedRequest(t, priv, now)
	if err := p.verifyRequest(r, now); err != nil {
		t.Fatal(err)
	}
	again := httptest.NewRequest(r.Method, r.RequestURI, nil)
	again.Header = r.Header.Clone()
	if err := p.verifyRequest(again, now.Add(time.Second)); err == nil || !strings.Contains(err.Error(), "replayed") {
		t.Fatalf("replay: %v", err)
	}
}

func TestUnsignedCoreHeadersRemoved(t *testing.T) {
	now := time.Now()
	priv := vectorKey()
	p := sigPlugin(nil)
	p.noticeSigning(advertFor("enforce", priv))
	r := signedRequest(t, priv, now)
	r.Header.Set("X-ApiCoreX-Permissions", "*:*") // added after Core signed
	if err := p.verifyRequest(r, now); err != nil {
		t.Fatal(err)
	}
	if v := r.Header.Get("X-ApiCoreX-Permissions"); v != "" {
		t.Fatalf("unsigned header kept: %q", v)
	}
	if r.Header.Get("X-ApiCoreX-User-ID") != "u1" {
		t.Fatal("signed header removed")
	}
}

func TestRotationAcceptsBothKeys(t *testing.T) {
	now := time.Now()
	old := vectorKey()
	_, next, _ := ed25519.GenerateKey(rand.Reader)
	p := sigPlugin(nil)
	p.noticeSigning(advertFor("enforce", next, old))
	if err := p.verifyRequest(signedRequest(t, old, now), now); err != nil {
		t.Fatalf("old key during rotation: %v", err)
	}
	if err := p.verifyRequest(signedRequest(t, next, now), now); err != nil {
		t.Fatalf("new key: %v", err)
	}
}

func TestSigningModes(t *testing.T) {
	for _, tc := range []struct {
		core, env, want string
	}{
		{"", "", ""},
		{"report", "", "report"},
		{"enforce", "", "enforce"},
		{"report", "enforce", "enforce"},
		{"enforce", "report", "enforce"}, // the environment never loosens
		{"", "enforce", "enforce"},
		{"", "report", "report"},
	} {
		p := sigPlugin(map[string]string{"APICOREX_HEADER_SIGNING": tc.env})
		if tc.core != "" {
			p.noticeSigning(advertFor(tc.core, vectorKey()))
		}
		if got := p.SigningMode(); got != tc.want {
			t.Errorf("core %q env %q: mode %q, want %q", tc.core, tc.env, got, tc.want)
		}
	}
}

// Through a real route: report serves and counts, enforce refuses, off
// does nothing, and Internal routes are never checked.
func TestMiddlewareOnRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	priv := vectorKey()
	build := func(mode string) *Plugin {
		p := sigPlugin(nil)
		if mode != "" {
			p.noticeSigning(advertFor(mode, priv))
		}
		p.GET("/students", func(c *gin.Context) { c.String(http.StatusOK, plugUser(c)) })
		p.Static("/admin", func(c *gin.Context) { c.String(http.StatusOK, "static") })
		p.Internal(http.MethodGet, "/internal/x", func(c *gin.Context) { c.String(http.StatusOK, "internal") })
		return p
	}
	forged := func(path string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("X-ApiCoreX-User-ID", "admin")
		return r
	}
	serve := func(p *Plugin, r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		p.engine.ServeHTTP(w, r)
		return w
	}

	enf := build("enforce")
	for _, path := range []string{"/students", "/admin/index.html"} {
		if w := serve(enf, forged(path)); w.Code != http.StatusUnauthorized {
			t.Errorf("enforce, forged %s: %d", path, w.Code)
		}
	}
	if w := serve(enf, forged("/internal/x")); w.Code != http.StatusOK {
		t.Errorf("enforce must not check Internal routes: %d", w.Code)
	}
	r := httptest.NewRequest(http.MethodGet, "/students", nil)
	r.Header.Set("X-ApiCoreX-User-ID", "u1")
	coreSign(t, priv, r, "schoolyze", time.Now())
	if w := serve(enf, r); w.Code != http.StatusOK || w.Body.String() != "u1" {
		t.Errorf("enforce, signed: %d %q", w.Code, w.Body.String())
	}

	rep := build("report")
	if w := serve(rep, forged("/students")); w.Code != http.StatusOK {
		t.Errorf("report must serve: %d", w.Code)
	}
	rr := rep.signingReport()["header_signing"].(map[string]any)
	if rr["failed"].(int64) != 1 || rr["mode"] != "report" || rr["last_failure"] != "no signing keys from Core yet" && rr["last_failure"] != "missing signature" {
		t.Errorf("report = %v", rr)
	}

	off := build("")
	if w := serve(off, forged("/students")); w.Code != http.StatusOK {
		t.Errorf("off: %d", w.Code)
	}
	if off.signingReport() != nil {
		t.Error("a plugin Core has not asked to verify reports nothing")
	}
}

func plugUser(c *gin.Context) string { return UserID(c) }

// On a request Core signed, the caller's address and network are Core's
// headers; unsigned (or in a plugin Core has not asked to verify), a
// Client-IP header is anybody's and is ignored.
func TestClientIPAndASNFromCoresSignedHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)
	priv := vectorKey()
	p := sigPlugin(nil)
	p.noticeSigning(advertFor("enforce", priv))
	var ip string
	var asn uint32
	p.GET("/who", func(c *gin.Context) { ip, asn = ClientIP(c), ClientASN(c); c.Status(http.StatusOK) })

	r := httptest.NewRequest(http.MethodGet, "/who", nil)
	r.RemoteAddr = "172.17.0.1:1"
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 172.18.0.5")
	r.Header.Set(HeaderClientIP, "37.111.200.9")
	r.Header.Set(HeaderClientASN, "24389")
	coreSign(t, priv, r, "schoolyze", time.Now())
	w := httptest.NewRecorder()
	p.engine.ServeHTTP(w, r)
	if w.Code != http.StatusOK || ip != "37.111.200.9" || asn != 24389 {
		t.Fatalf("signed: %d ip %q asn %d", w.Code, ip, asn)
	}

	off := sigPlugin(nil)
	off.GET("/who", func(c *gin.Context) { ip, asn = ClientIP(c), ClientASN(c); c.Status(http.StatusOK) })
	r = httptest.NewRequest(http.MethodGet, "/who", nil)
	r.RemoteAddr = "172.17.0.1:1"
	r.Header.Set("X-Forwarded-For", "172.18.0.5")
	r.Header.Set(HeaderClientIP, "1.2.3.4")
	r.Header.Set(HeaderClientASN, "13335")
	off.engine.ServeHTTP(httptest.NewRecorder(), r)
	if ip != "172.18.0.5" || asn != 0 {
		t.Fatalf("unverified: ip %q asn %d — the caller's headers were believed", ip, asn)
	}
}
