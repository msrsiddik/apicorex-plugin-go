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
	if w := call("/guardians", student); w.Code != http.StatusForbidden {
		t.Fatalf("student on a guardians' route: %d", w.Code)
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
