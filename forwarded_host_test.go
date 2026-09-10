package plugin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestForwardedHost(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name   string
		header string
		want   string
	}{
		{"a plain hostname", "abc.example.com", "abc.example.com"},
		{"the port survives, for callers that care", "abc.localhost:9999", "abc.localhost:9999"},
		// An older Core injects nothing. Reporting "" lets a caller fall back to
		// a scheme that needs no host, which is the behaviour that always works.
		{"absent", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodGet, "/x", nil)
			// The address Core's director puts here — never what the browser
			// typed. Set explicitly so this test fails if ForwardedHost is ever
			// "helpfully" made to fall back to it.
			c.Request.Host = "host.docker.internal:50053"
			if tt.header != "" {
				c.Request.Header.Set(HeaderForwardedHost, tt.header)
			}

			if got := ForwardedHost(c); got != tt.want {
				t.Errorf("ForwardedHost() = %q, want %q", got, tt.want)
			}
		})
	}
}
