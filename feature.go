package plugin

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// Plugin features — the modules an institution has, as opposed to the
// permissions a user holds.
//
// The two answer different questions and are enforced in different places:
//
//	permission → may THIS USER do it?          Core enforces, handlers re-check
//	feature    → does THIS INSTITUTION have it? only the plugin can enforce
//
// Core cannot police features without being told which of a plugin's routes
// belong to which module, and that is exactly the domain knowledge the plugin
// architecture keeps out of Core. So the gateway injects the resolved set and
// this package does the rest.
//
// Identity resolves the set from the tenant's plan plus any platform-admin
// override, and Core injects it on every request alongside the permissions —
// the same introspection call, so there is no extra round trip.

// HeaderFeatures carries the tenant's enabled modules, comma-separated and
// qualified as "plugin:key". Injected by Core; a client-supplied value is
// stripped at the gateway before anything sees it.
const HeaderFeatures = "X-ApiCoreX-Features"

// DeclaredFeature is a user-visible module this plugin offers, advertised in
// the manifest so an operator can package it into a plan.
//
// Granularity is a whole area of the product — "fees", "exams" — not individual
// buttons. Finer than that and the packaging matrix grows faster than anybody
// can reason about what a given institution actually sees.
type DeclaredFeature struct {
	Key   string `json:"key"`             // plugin-scoped, e.g. "fees"
	Label string `json:"label"`           // human name, shown in the console
	Group string `json:"group,omitempty"` // display grouping, e.g. "Finance"
	// DefaultEnabled is what a tenant gets while no plan mentions this feature.
	// A pointer so "not stated" stays distinct from "stated false": omitted
	// means on, which is what keeps an existing deployment unchanged the day it
	// starts declaring features.
	DefaultEnabled *bool `json:"default_enabled,omitempty"`
}

// DeclareFeatures advertises the modules this plugin offers for packaging.
//
// Declaring does not enforce, exactly as with DeclarePermissions: it governs
// what an operator can sell. RequireFeature is what turns a declaration into a
// closed door.
func (p *Plugin) DeclareFeatures(features ...DeclaredFeature) {
	p.declaredFeatures = append(p.declaredFeatures, features...)
}

// DeclaredFeatures returns the declared modules, so tests can check that every
// key the routes and menu reference is actually declared. A mismatch is
// otherwise silent in the worst way: a guard on an undeclared key can never be
// switched on, so the screen it protects is unreachable for everyone.
func (p *Plugin) DeclaredFeatures() []DeclaredFeature {
	out := make([]DeclaredFeature, len(p.declaredFeatures))
	copy(out, p.declaredFeatures)
	return out
}

// Features returns the tenant's enabled modules as qualified keys.
func Features(c *gin.Context) []string {
	v := c.GetHeader(HeaderFeatures)
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

// HasFeature reports whether this plugin's named module is enabled for the
// caller's institution.
//
// key is bare ("fees"); the plugin's own name is prepended, so one plugin can
// never read another's modules by guessing a key both happen to use.
//
// A request carrying no features header at all is treated as having none. That
// is the safe direction — an unresolved tenant sees a smaller product rather
// than a free one — and it is visible: the module simply is not there, which
// gets reported, unlike a silent entitlement.
func (p *Plugin) HasFeature(c *gin.Context, key string) bool {
	want := p.cfg.Name + ":" + key
	for _, f := range Features(c) {
		if f == want {
			return true
		}
	}
	return false
}

// RequireFeature blocks a route when the institution does not have the module.
//
// Necessary, not decorative: hiding a menu entry stops nobody from typing the
// URL, and the whole point of packaging is that an institution which has not
// bought a module cannot use it. This is the same belt-and-braces rule the
// permission checks already follow.
//
// The status is 404, not 403. A module an institution does not have should look
// like it does not exist, rather than like a locked door — a 403 tells anyone
// probing exactly which modules are on the other side, and tells a member of
// staff their own colleague is hiding something from them.
func (p *Plugin) RequireFeature(key string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if p.HasFeature(c, key) {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusNotFound, gin.H{
			"error": gin.H{"code": "not_found", "message": "not found"},
		})
	}
}
