package plugin

import "testing"

// The two kinds of surface, and the difference that matters: one takes its
// institution from the URL, the other from the session. Core reads this to
// decide whether to write a tenant slug into the path or to enforce one against
// the caller's session, so a surface declared the wrong way is a routing bug in
// one direction and an authorization bug in the other.
func TestDeclareDomainSurfaces(t *testing.T) {
	p := &Plugin{}
	p.DeclareDomainSurface("website", "/site")
	p.DeclareSessionDomainSurface("panel", "/school")

	got := p.DeclaredDomainSurfaces()
	if len(got) != 2 {
		t.Fatalf("declared %d surfaces, want 2", len(got))
	}
	if got[0].Surface != "website" || got[0].SessionScoped {
		t.Errorf("website = %+v, want a path-scoped surface", got[0])
	}
	if got[1].Surface != "panel" || !got[1].SessionScoped {
		t.Errorf("panel = %+v, want a session-scoped surface", got[1])
	}

	// The accessor hands out a copy: a caller sorting or truncating it must not
	// quietly re-declare this plugin's surfaces.
	got[0].Surface = "mutated"
	if p.DeclaredDomainSurfaces()[0].Surface != "website" {
		t.Error("mutating the returned slice changed the plugin's own declaration")
	}
}
