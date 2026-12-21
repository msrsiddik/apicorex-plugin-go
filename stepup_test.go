package plugin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func stepUpRequest(t *testing.T, window time.Duration, header string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.POST("/guardians", RequireStepUp(window), func(c *gin.Context) { c.Status(http.StatusNoContent) })
	req := httptest.NewRequest(http.MethodPost, "/guardians", nil)
	if header != "" {
		req.Header.Set(HeaderStepUpAt, header)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func ago(d time.Duration) string { return strconv.FormatInt(time.Now().Add(-d).Unix(), 10) }

func TestRequireStepUp(t *testing.T) {
	cases := []struct {
		name   string
		window time.Duration
		header string
		want   int
	}{
		{"fresh proof passes", 0, ago(2 * time.Minute), http.StatusNoContent},
		{"just inside the window", 0, ago(9*time.Minute + 50*time.Second), http.StatusNoContent},
		{"older than the window", 0, ago(11 * time.Minute), http.StatusForbidden},
		{"no proof at all", 0, "", http.StatusForbidden},
		{"garbage is no proof", 0, "yesterday", http.StatusForbidden},
		{"a route may ask for less", 2 * time.Minute, ago(5 * time.Minute), http.StatusForbidden},
		{"slightly ahead clock is fine", 0, ago(-30 * time.Second), http.StatusNoContent},
		{"far future is not", 0, ago(-time.Hour), http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := stepUpRequest(t, tc.window, tc.header)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d (%s)", w.Code, tc.want, w.Body)
			}
			if w.Code != http.StatusForbidden {
				return
			}
			var body StepUpRequiredResponse
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			wantAge := int(StepUpWindow.Seconds())
			if tc.window > 0 {
				wantAge = int(tc.window.Seconds())
			}
			if body.Code != "step_up_required" || body.MaxAgeSeconds != wantAge || body.StepUp != StepUpPath {
				t.Errorf("body = %+v", body)
			}
		})
	}
}

// An account is sent to its own step-up, and passes on its own proof.
func TestRequireStepUpForAccounts(t *testing.T) {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.POST("/pay", RequireStepUp(0), func(c *gin.Context) { c.Status(http.StatusNoContent) })
	send := func(userType, at string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/pay", nil)
		req.Header.Set(HeaderUserType, userType)
		if at != "" {
			req.Header.Set(HeaderStepUpAt, at)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}
	for userType, want := range map[string]string{UserTypeAccount: AccountStepUpPath, "staff": StepUpPath, "": StepUpPath} {
		w := send(userType, "")
		var body StepUpRequiredResponse
		json.Unmarshal(w.Body.Bytes(), &body) //nolint:errcheck
		if w.Code != http.StatusForbidden || body.StepUp != want {
			t.Fatalf("%q: %d %+v", userType, w.Code, body)
		}
	}
	if w := send(UserTypeAccount, ago(time.Minute)); w.Code != http.StatusNoContent {
		t.Fatalf("fresh account: %d", w.Code)
	}
}
