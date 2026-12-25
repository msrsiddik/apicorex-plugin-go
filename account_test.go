package plugin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// A route opened to accounts says so in the manifest; others do not.
func TestForAccountsReachesManifest(t *testing.T) {
	p := New(Config{Name: "edukorno", Version: "0.1.0"})
	ok := func(c *gin.Context) {}
	p.GET("/links", ok)
	p.GET("/links/:id", ok)
	p.GET("/staff", ok)
	p.ForAccounts("/links")
	p.ForAccounts("/links/:id")
	raw, _ := json.Marshal(p.buildManifest()["routes"])
	var routes []route
	if err := json.Unmarshal(raw, &routes); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range routes {
		got[r.Path] = r.Accounts
	}
	if !got["/links"] || !got["/links/:id"] || got["/staff"] {
		t.Fatalf("accounts flags: %v", got)
	}
	if strings.Contains(string(raw), `"path":"/staff","public":false,"accounts"`) {
		t.Fatal("accounts written for a route not opened to them")
	}
}

func TestRequireAccount(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/any", RequireAccount(), func(c *gin.Context) { c.String(200, AccountID(c)+" "+AccountKind(c)) })
	r.GET("/guardians", RequireAccount(AccountGuardian), func(c *gin.Context) { c.Status(200) })
	r.GET("/students", RequireAccount(AccountStudent), func(c *gin.Context) { c.Status(200) })
	r.GET("/either", RequireAccount(AccountStudent, AccountGuardian), func(c *gin.Context) { c.Status(200) })
	guardianH := map[string]string{HeaderAccountID: "ac_2", HeaderAccountKind: AccountGuardian, HeaderUserType: UserTypeAccount}
	call := func(path string, h map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		for k, v := range h {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}
	student := map[string]string{HeaderAccountID: "ac_1", HeaderAccountKind: AccountStudent, HeaderUserType: UserTypeAccount}
	if w := call("/any", student); w.Code != 200 || w.Body.String() != "ac_1 student" {
		t.Fatalf("student: %d %s", w.Code, w.Body.String())
	}
	if w := call("/guardians", student); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":"not_guardian"`) {
		t.Fatalf("student on a guardians' route: %d %s", w.Code, w.Body)
	}
	if w := call("/students", guardianH); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":"not_student"`) {
		t.Fatalf("guardian on a students' route: %d %s", w.Code, w.Body)
	}
	if w := call("/either", map[string]string{HeaderAccountID: "ac_3", HeaderAccountKind: "tutor", HeaderUserType: UserTypeAccount}); w.Code != http.StatusForbidden ||
		!strings.Contains(w.Body.String(), `"code":"wrong_account_kind"`) {
		t.Fatalf("another kind on a two-kind route: %d %s", w.Code, w.Body)
	}
	if w := call("/either", student); w.Code != 200 {
		t.Fatalf("student on a two-kind route: %d", w.Code)
	}
	guardian := map[string]string{HeaderAccountID: "ac_2", HeaderAccountKind: AccountGuardian, HeaderUserType: UserTypeAccount}
	if w := call("/guardians", guardian); w.Code != 200 {
		t.Fatalf("guardian: %d", w.Code)
	}
	for name, h := range map[string]map[string]string{
		"nobody":     nil,
		"staff":      {HeaderUserID: "u_1", HeaderUserType: "tenant_user"},
		"no type":    {HeaderAccountID: "ac_1", HeaderAccountKind: AccountStudent},
		"staff type": {HeaderAccountID: "ac_1", HeaderAccountKind: AccountStudent, HeaderUserType: "tenant_user"},
	} {
		if w := call("/any", h); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
}

// A device waiting for approval, or a request through a Core that does not
// say, is held back; only "true" lets it through.
func TestRequireApprovedAccount(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/records", RequireApprovedAccount(), func(c *gin.Context) { c.Status(200) })
	r.GET("/guardians", RequireApprovedAccount(AccountGuardian), func(c *gin.Context) { c.Status(200) })
	r.GET("/open", RequireAccount(), func(c *gin.Context) { c.Status(200) })
	call := func(path string, h map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		for k, v := range h {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}
	account := func(kind, approved string) map[string]string {
		h := map[string]string{HeaderAccountID: "ac_1", HeaderAccountKind: kind, HeaderUserType: UserTypeAccount}
		if approved != "" {
			h[HeaderAccountApproved] = approved
		}
		return h
	}
	if w := call("/records", account(AccountStudent, "true")); w.Code != 200 {
		t.Fatalf("approved: %d %s", w.Code, w.Body)
	}
	for _, v := range []string{"", "false", "1", "TRUE"} {
		w := call("/records", account(AccountStudent, v))
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":"not_approved"`) {
			t.Errorf("approved=%q: %d %s", v, w.Code, w.Body)
		}
		// RequireAccount alone does not ask.
		if w := call("/open", account(AccountStudent, v)); w.Code != 200 {
			t.Errorf("RequireAccount, approved=%q: %d", v, w.Code)
		}
	}
	// The kind is checked first; anyone else is still 401.
	if w := call("/guardians", account(AccountStudent, "false")); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":"not_guardian"`) {
		t.Fatalf("student on a guardians' route: %d %s", w.Code, w.Body)
	}
	staff := map[string]string{HeaderUserID: "u_1", HeaderUserType: "tenant_user", HeaderAccountApproved: "true"}
	if w := call("/records", staff); w.Code != http.StatusUnauthorized {
		t.Fatalf("staff: %d", w.Code)
	}
	if AccountApproved(&gin.Context{Request: httptest.NewRequest("GET", "/", nil)}) {
		t.Fatal("no headers counted as approved")
	}
}
