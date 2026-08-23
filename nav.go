package plugin

import (
	"encoding/base64"
	"encoding/json"

	"github.com/gin-gonic/gin"
)

// Declaring sidebar entries, and reading back the suite's merged menu.
//
// A plugin declares what it offers and renders what it is given. It never
// learns that another plugin exists: Core collects the declarations, drops the
// entries this user cannot open, and injects the union — see
// apicorex/internal/dispatcher/nav.go.

// NavItem is one entry this plugin offers the suite's sidebar.
type NavItem struct {
	// Key identifies the entry within this plugin. Plugin name plus key is what
	// makes it unique across the suite, so two plugins may both have "reports".
	Key string `json:"key"`

	// Labels is the text per locale ("bn", "en"), already translated.
	//
	// Not a translation key: a key means something only to the catalogue that
	// defines it, and no plugin can read another's. Core cannot translate
	// either — it holds no catalogue. So the strings travel, which means a
	// plugin ships its nav labels in every locale the suite supports.
	Labels map[string]string `json:"labels"`

	Icon string `json:"icon,omitempty"`
	// Href includes this plugin's own prefix, since that is what Core proxies.
	Href string `json:"href"`

	// Permission and Feature hide the entry from someone who could not open it
	// or whose tenant has not bought the module. Core does the filtering,
	// because Core is what holds the caller's grants.
	Permission string `json:"permission,omitempty"`
	Feature    string `json:"feature,omitempty"`

	// Group and Sort place the entry. A plugin orders its own entries and
	// cannot reorder anyone else's.
	Group string `json:"group,omitempty"`
	Sort  int    `json:"sort,omitempty"`

	// GroupLabels names the group per locale, for the heading a merged sidebar
	// puts above the run. Same reasoning as Labels: nobody downstream can
	// translate it, so the words travel.
	GroupLabels map[string]string `json:"group_labels,omitempty"`

	// GroupSort orders this group against other plugins' groups. Lower first;
	// ties fall back to the group name so the menu never reorders itself
	// between page loads.
	//
	// It exists because alphabetical order is an accident: it put the ledger's
	// three entries above the school's dashboard purely because "accounting"
	// precedes "schoolyze". A number lets the suite say which product leads
	// without any plugin knowing what the others are called.
	GroupSort int `json:"group_sort,omitempty"`
}

// DeclareNav advertises this plugin's sidebar entries in the manifest.
func (p *Plugin) DeclareNav(items ...NavItem) {
	p.nav = append(p.nav, items...)
}

// DeclaredNav returns what has been declared, for tests.
func (p *Plugin) DeclaredNav() []NavItem { return p.nav }

// MergedNavItem is one entry of the menu Core assembled.
type MergedNavItem struct {
	// Plugin is which plugin owns the entry — how a panel marks the section of
	// the suite the user is currently in.
	Plugin string            `json:"plugin"`
	Key    string            `json:"key"`
	Labels map[string]string `json:"labels"`
	Icon   string            `json:"icon,omitempty"`
	Href   string            `json:"href"`
	Group  string            `json:"group,omitempty"`
	// GroupLabels names the group per locale — the heading above this run.
	GroupLabels map[string]string `json:"group_labels,omitempty"`
}

// GroupLabel picks the group heading's text for a locale, falling back to the
// group key so a heading is never blank.
func (m MergedNavItem) GroupLabel(locale string) string {
	if s, ok := m.GroupLabels[locale]; ok && s != "" {
		return s
	}
	for _, s := range m.GroupLabels {
		if s != "" {
			return s
		}
	}
	return m.Group
}

// Label picks the entry's text for a locale, falling back rather than rendering
// nothing.
//
// A blank sidebar entry is worse than one in the wrong language: the user can
// read past an English label, and cannot click on emptiness.
func (m MergedNavItem) Label(locale string) string {
	if s, ok := m.Labels[locale]; ok && s != "" {
		return s
	}
	for _, s := range m.Labels {
		if s != "" {
			return s
		}
	}
	return m.Key
}

// MergedNav returns the suite's menu for this request, or nil.
//
// Nil is an ordinary answer, not a failure: Core sends the header only for
// requests a person is making, only when a plugin declared entries, and not at
// all when the menu grew too large for a header. A panel that gets nothing falls
// back to its own menu, which is what it had before any of this existed.
func MergedNav(c *gin.Context) []MergedNavItem {
	raw := c.GetHeader(HeaderNav)
	if raw == "" {
		return nil
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil
	}
	var items []MergedNavItem
	if err := json.Unmarshal(decoded, &items); err != nil {
		return nil
	}
	return items
}
