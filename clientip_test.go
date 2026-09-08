package plugin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// The failure this exists to prevent: a caller naming themselves.
//
// gin's default trusts every proxy and answers with the leftmost entry of
// X-Forwarded-For, which is whatever the sender typed. Anything counting by
// address — an OTP, a login, a public form — was counting that.
func TestClientIPIgnoresWhatTheCallerClaims(t *testing.T) {
	// Core appends what it saw; everything before it came from the caller.
	got := clientIPFor(t, 0, "203.0.113.9", "1.2.3.4, 9.9.9.9, 198.51.100.7")
	if got != "198.51.100.7" {
		t.Errorf("ClientIP = %q, want the address Core appended (198.51.100.7)", got)
	}

	// The classic spoof: one entry, entirely invented.
	if got := clientIPFor(t, 0, "203.0.113.9", "10.0.0.1"); got != "10.0.0.1" {
		// With no proxy in front of Core there is exactly one appended entry,
		// so a single-entry header IS Core's. This asserts we read that one —
		// the spoof is only possible with more entries, covered above.
		t.Errorf("ClientIP = %q, want 10.0.0.1", got)
	}
}

// A rate limit is only a limit if two requests that vary the header still count
// as one sender.
func TestVaryingTheHeaderDoesNotChangeTheAnswer(t *testing.T) {
	first := clientIPFor(t, 0, "203.0.113.9", "1.1.1.1, 198.51.100.7")
	second := clientIPFor(t, 0, "203.0.113.9", "2.2.2.2, 198.51.100.7")
	third := clientIPFor(t, 0, "203.0.113.9", "3.3.3.3, 4.4.4.4, 5.5.5.5, 198.51.100.7")
	if first != second || second != third {
		t.Errorf("one sender read as three: %q, %q, %q", first, second, third)
	}
}

// With a TLS terminator in front of Core, the rightmost entry is that
// terminator and the caller is one further left.
func TestExtraProxiesMoveTheAnswerLeft(t *testing.T) {
	const chain = "1.2.3.4, 198.51.100.7, 172.16.0.2"
	if got := clientIPFor(t, 1, "203.0.113.9", chain); got != "198.51.100.7" {
		t.Errorf("with one proxy in front of Core, ClientIP = %q, want 198.51.100.7", got)
	}
	if got := clientIPFor(t, 0, "203.0.113.9", chain); got != "172.16.0.2" {
		t.Errorf("with none, ClientIP = %q, want 172.16.0.2", got)
	}
}

// A header shorter than the hops we expect is a request that did not come
// through the proxies it should have. Reaching further left would be reading
// the caller's own value, so it falls back to the socket.
func TestAShortChainFallsBackToThePeer(t *testing.T) {
	for name, tc := range map[string]struct {
		hops int
		xff  string
	}{
		"no header at all":    {0, ""},
		"one hop short":       {1, "198.51.100.7"},
		"nothing that parses": {0, "not-an-address, also-not"},
	} {
		if got := clientIPFor(t, tc.hops, "203.0.113.9", tc.xff); got != "203.0.113.9" {
			t.Errorf("%s: ClientIP = %q, want the peer 203.0.113.9", name, got)
		}
	}
}

// Values from the network that are not addresses are dropped rather than
// returned: the result is counted and logged, and an arbitrary string has no
// business in either.
func TestRubbishInTheChainIsSkipped(t *testing.T) {
	if got := clientIPFor(t, 0, "203.0.113.9", "1.2.3.4, <script>, 198.51.100.7"); got != "198.51.100.7" {
		t.Errorf("ClientIP = %q, want 198.51.100.7", got)
	}
	// An address with a port, and an IPv6 one, are still addresses.
	if got := clientIPFor(t, 0, "203.0.113.9", "198.51.100.7:41234"); got != "198.51.100.7" {
		t.Errorf("a port was not stripped: %q", got)
	}
	if got := clientIPFor(t, 0, "203.0.113.9", "2001:db8::1"); got != "2001:db8::1" {
		t.Errorf("an IPv6 address was dropped: %q", got)
	}
}

// gin's own accessor must not be the spoofable one any more. It reports the
// peer, which in a real deployment is Core — truthful and useless, which is the
// right pair for something a caller can reach.
func TestGinsOwnClientIPNoLongerReadsTheHeader(t *testing.T) {
	p := New(Config{Name: "test", Version: "0"})
	var ginSaw, ourSaw string
	p.engine.GET("/probe", func(c *gin.Context) {
		ginSaw, ourSaw = c.ClientIP(), ClientIP(c)
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/probe", nil)
	req.RemoteAddr = "203.0.113.9:5000"
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 198.51.100.7")
	p.engine.ServeHTTP(httptest.NewRecorder(), req)

	if ginSaw != "203.0.113.9" {
		t.Errorf("c.ClientIP() = %q — it is still reading the header", ginSaw)
	}
	if ourSaw != "198.51.100.7" {
		t.Errorf("plugin.ClientIP() = %q, want 198.51.100.7", ourSaw)
	}
}

// clientIPFor runs one request through a plugin configured with hops extra
// proxies, so the middleware that carries the count is in the path.
func clientIPFor(t *testing.T, hops int, remoteAddr, xff string) string {
	t.Helper()
	p := New(Config{Name: "test", Version: "0", ExtraTrustedProxies: hops})
	var got string
	p.engine.GET("/probe", func(c *gin.Context) {
		got = ClientIP(c)
		c.Status(http.StatusOK)
	})
	req := httptest.NewRequest(http.MethodGet, "/probe", nil)
	req.RemoteAddr = remoteAddr + ":5000"
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	p.engine.ServeHTTP(httptest.NewRecorder(), req)
	return got
}
