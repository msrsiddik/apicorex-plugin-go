package plugin

import (
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestCSPNonce(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for in, want := range map[string]string{
		"nPS0VT8RJhFDvx5C3UlOAtFC": "nPS0VT8RJhFDvx5C3UlOAtFC",
		"ab+/=_-":                  "ab+/=_-",
		"":                         "",
		`x" onload="alert(1)`:      "",
		"a b":                      "",
		string(make([]byte, 65)):   "",
	} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest("GET", "/", nil)
		if in != "" {
			c.Request.Header.Set(HeaderCSPNonce, in)
		}
		if got := CSPNonce(c); got != want {
			t.Errorf("CSPNonce(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAddCSPNonce(t *testing.T) {
	in := []byte(`<head><script src="/a.js"></script></head><body><script>x()</script></body>`)
	want := `<head><script nonce="N1" src="/a.js"></script></head><body><script nonce="N1">x()</script></body>`
	if got := string(AddCSPNonce(in, "N1")); got != want {
		t.Errorf("got %s", got)
	}
	if got := string(AddCSPNonce(in, "")); got != string(in) {
		t.Errorf("empty nonce changed the page: %s", got)
	}
}
