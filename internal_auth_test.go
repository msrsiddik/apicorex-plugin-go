package plugin

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	schoolKey = "school-key-0123456789"
	acctKey   = "accounting-key-0123456789"
	sharedKey = "shared-key-0123456789"
)

func internalPlugin(env map[string]string) *Plugin {
	gin.SetMode(gin.TestMode)
	if env == nil {
		env = map[string]string{}
	}
	if _, ok := env["PLUGIN_KEYS"]; !ok {
		env["PLUGIN_KEYS"] = "schoolyze=" + schoolKey + ", accounting=" + acctKey
	}
	if _, ok := env["PLUGIN_API_KEY"]; !ok {
		env["PLUGIN_API_KEY"] = sharedKey
	}
	p := New(Config{Name: "identity"})
	p.settings.getenv = func(k string) string { return env[k] }
	p.noticeSigning(advertFor("report", vectorKey()))
	p.InternalFrom(http.MethodPost, "/internal/members", []string{"schoolyze"}, func(c *gin.Context) {
		c.String(http.StatusOK, "caller=%s", Caller(c))
	})
	p.InternalFrom(http.MethodGet, "/internal/roles", []string{CallerAnyPlugin}, func(c *gin.Context) {
		c.String(http.StatusOK, "caller=%s", Caller(c))
	})
	p.InternalFrom(http.MethodPost, "/internal/introspect", []string{CallerCore}, func(c *gin.Context) {
		b := make([]byte, 64)
		n, _ := c.Request.Body.Read(b)
		c.String(http.StatusOK, "caller=%s body=%s", Caller(c), b[:n])
	})
	return p
}

func call(p *Plugin, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	p.engine.ServeHTTP(w, r)
	return w
}

func withKey(path, key string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
	if key != "" {
		r.Header.Set("X-Plugin-Key", key)
	}
	return r
}

// coreCall builds an internal request signed by Core with a hash of body.
func coreCall(t *testing.T, path, body string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	sum := sha256.Sum256([]byte(body))
	r.Header.Set(HeaderContentSHA256, hex.EncodeToString(sum[:]))
	coreSign(t, vectorKey(), r, "identity", time.Now())
	return r
}

func TestInternalFromKeys(t *testing.T) {
	p := internalPlugin(nil)
	cases := []struct {
		name, path, key string
		code            int
		body            string
	}{
		{"listed caller", "/internal/members", schoolKey, 200, "caller=schoolyze"},
		{"known caller not listed", "/internal/members", acctKey, 403, ""},
		{"unknown key", "/internal/members", "nobody-knows-this-key", 401, ""},
		{"no key", "/internal/members", "", 401, ""},
		{"shared key while accepted", "/internal/members", sharedKey, 200, "caller="},
		{"plugin key on a core-only route", "/internal/introspect", schoolKey, 403, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := call(p, withKey(tc.path, tc.key))
			if w.Code != tc.code || (tc.body != "" && w.Body.String() != tc.body) {
				t.Fatalf("%d %q, want %d %q", w.Code, w.Body.String(), tc.code, tc.body)
			}
		})
	}
	rep := p.internalReport()["internal_calls"].(map[string]int64)
	if rep["schoolyze"] != 1 || rep["shared"] != 1 || rep["refused"] != 4 {
		t.Fatalf("report = %v", rep)
	}
}

func TestSharedKeyRefusedWhenCoreSaysSo(t *testing.T) {
	p := internalPlugin(nil)
	no := false
	p.noticeAcceptShared(&no)
	if w := call(p, withKey("/internal/members", sharedKey)); w.Code != http.StatusUnauthorized ||
		!strings.Contains(w.Body.String(), "no longer accepted") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if w := call(p, withKey("/internal/members", schoolKey)); w.Code != http.StatusOK {
		t.Fatalf("own key after the switch: %d", w.Code)
	}

	env := internalPlugin(map[string]string{"APICOREX_ACCEPT_SHARED_KEY": "false"})
	yes := true
	env.noticeAcceptShared(&yes)
	if w := call(env, withKey("/internal/members", sharedKey)); w.Code != http.StatusUnauthorized {
		t.Fatalf("environment refuses whatever Core says: %d", w.Code)
	}
}

func TestCoreSignedInternalCall(t *testing.T) {
	p := internalPlugin(nil)
	w := call(p, coreCall(t, "/internal/introspect", `{"token_hash":"abc"}`))
	if w.Code != http.StatusOK || w.Body.String() != `caller=core body={"token_hash":"abc"}` {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}

	// Signed for one body, sent with another.
	r := coreCall(t, "/internal/introspect", `{"token_hash":"abc"}`)
	r.Body = http.NoBody
	r.Body = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"token_hash":"zzz"}`)).Body
	if w := call(p, r); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "body does not match") {
		t.Fatalf("swapped body: %d %s", w.Code, w.Body.String())
	}

	// No body hash: the signature would cover the route and not what is asked.
	r = httptest.NewRequest(http.MethodPost, "/internal/introspect", strings.NewReader(`{}`))
	coreSign(t, vectorKey(), r, "identity", time.Now())
	if w := call(p, r); w.Code != http.StatusUnauthorized {
		t.Fatalf("no body hash: %d", w.Code)
	}

	// Core is not a caller of /internal/members.
	if w := call(p, coreCall(t, "/internal/members", `{}`)); w.Code != http.StatusUnauthorized {
		t.Fatalf("core on a route it is not listed for: %d", w.Code)
	}

	// Replay.
	r1 := coreCall(t, "/internal/introspect", `{}`)
	r2 := httptest.NewRequest(http.MethodPost, "/internal/introspect", strings.NewReader(`{}`))
	r2.Header = r1.Header.Clone()
	call(p, r1)
	if w := call(p, r2); w.Code != http.StatusUnauthorized {
		t.Fatalf("replayed core call: %d", w.Code)
	}

	// Signed by a key Core does not advertise: a forged "core".
	other := internalPlugin(nil)
	other.noticeSigning(&sigAdvert{Mode: "report"})
	if w := call(other, coreCall(t, "/internal/introspect", `{}`)); w.Code != http.StatusUnauthorized {
		t.Fatalf("unknown signing key: %d", w.Code)
	}
}

func TestAnyKeyedPlugin(t *testing.T) {
	p := internalPlugin(nil)
	for key, want := range map[string]int{acctKey: 200, schoolKey: 200, "nobody-knows-this-key": 401} {
		r := httptest.NewRequest(http.MethodGet, "/internal/roles", nil)
		r.Header.Set("X-Plugin-Key", key)
		if w := call(p, r); w.Code != want {
			t.Errorf("key %s: %d, want %d", key[:6], w.Code, want)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/internal/roles", nil)
	sum := sha256.Sum256(nil)
	r.Header.Set(HeaderContentSHA256, hex.EncodeToString(sum[:]))
	coreSign(t, vectorKey(), r, "identity", time.Now())
	if w := call(p, r); w.Code == http.StatusOK {
		t.Fatal(`"*" admitted Core, which it does not name`)
	}
}

func TestParseCallerKeys(t *testing.T) {
	keys, err := ParseCallerKeys("a=0123456789abcdef,\n b = fedcba9876543210 ,core=0123456789abcdef,c=short,a=0123456789abcdeX,junk")
	if len(keys) != 2 || keys["a"] != "0123456789abcdef" || keys["b"] != "fedcba9876543210" {
		t.Fatalf("keys = %v", keys)
	}
	for _, want := range []string{`"core" cannot`, "c's key is shorter", "a is listed twice", "without name=key"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v lacks %q", err, want)
		}
	}
}
