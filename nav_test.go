package plugin

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestLabelPrefersTheAskedLocale(t *testing.T) {
	m := MergedNavItem{Key: "accounts", Labels: map[string]string{"bn": "হিসাব তালিকা", "en": "Accounts"}}
	if got := m.Label("bn"); got != "হিসাব তালিকা" {
		t.Fatalf("bn: %q", got)
	}
	if got := m.Label("en"); got != "Accounts" {
		t.Fatalf("en: %q", got)
	}
}

func TestLabelFallsBackRatherThanRenderingNothing(t *testing.T) {
	// A blank sidebar entry is worse than one in the wrong language: a user can
	// read past an English label and cannot click on emptiness.
	m := MergedNavItem{Key: "accounts", Labels: map[string]string{"en": "Accounts"}}
	if got := m.Label("bn"); got != "Accounts" {
		t.Fatalf("missing locale fell back to %q", got)
	}
	empty := MergedNavItem{Key: "accounts"}
	if got := empty.Label("bn"); got != "accounts" {
		t.Fatalf("no labels at all gave %q, want the key", got)
	}
}

func TestMergedNavReadsWhatCoreSent(t *testing.T) {
	items := []MergedNavItem{
		{Plugin: "schoolyze", Key: "students", Href: "/school/students",
			Labels: map[string]string{"bn": "শিক্ষার্থী"}},
		{Plugin: "accounting", Key: "accounts", Href: "/accounting/accounts",
			Labels: map[string]string{"bn": "হিসাব তালিকা"}},
	}
	raw, _ := json.Marshal(items)
	c := contextWithNav(base64.StdEncoding.EncodeToString(raw))

	got := MergedNav(c)
	if len(got) != 2 {
		t.Fatalf("got %d entries", len(got))
	}
	if got[1].Label("bn") != "হিসাব তালিকা" {
		t.Fatalf("Bangla did not survive the header: %q", got[1].Label("bn"))
	}
}

func TestMergedNavIsNilWhenThereIsNoHeader(t *testing.T) {
	// The ordinary case, not a failure: Core sends this only for requests a
	// person is making, and not at all when the menu outgrew a header. A panel
	// that gets nothing falls back to its own menu.
	if got := MergedNav(contextWithNav("")); got != nil {
		t.Fatalf("got %v, want nil", got)
	}
}

func TestMergedNavIgnoresRubbish(t *testing.T) {
	// A header this plugin cannot read must not take the page down with it —
	// falling back to the plugin's own menu is a working page.
	for _, raw := range []string{"not base64!!", base64.StdEncoding.EncodeToString([]byte("{not json"))} {
		if got := MergedNav(contextWithNav(raw)); got != nil {
			t.Fatalf("%q decoded to %v", raw, got)
		}
	}
}

func TestDeclareNavCollects(t *testing.T) {
	p := New(Config{Name: "accounting", Version: "0.1.0"})
	p.DeclareNav(NavItem{Key: "accounts", Href: "/accounting/accounts"})
	p.DeclareNav(NavItem{Key: "journal", Href: "/accounting/journal"})
	if got := len(p.DeclaredNav()); got != 2 {
		t.Fatalf("declared %d entries", got)
	}
}

func contextWithNav(header string) *gin.Context {
	gin.SetMode(gin.ReleaseMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	if header != "" {
		c.Request.Header.Set(HeaderNav, header)
	}
	return c
}
