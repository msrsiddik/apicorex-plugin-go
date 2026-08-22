package plugin

import "testing"

// A declared domain surface reaches the manifest Core reads — the whole
// point of DeclareDomainSurface (see docs/multi-tenant-plan.md Phase 3).
func TestDeclareDomainSurface_ReachesManifest(t *testing.T) {
	p := New(Config{Name: "schoolyze", Version: "0.1.0"})
	p.DeclareDomainSurface("portal", "/school/portal")
	p.DeclareDomainSurface("website", "/site")

	m := p.buildManifest()
	surfaces, ok := m["domain_surfaces"].([]DomainSurface)
	if !ok {
		t.Fatalf("domain_surfaces has type %T, want []DomainSurface", m["domain_surfaces"])
	}
	if len(surfaces) != 2 {
		t.Fatalf("got %d surfaces, want 2: %+v", len(surfaces), surfaces)
	}
	if surfaces[0].Surface != "portal" || surfaces[0].PathPrefix != "/school/portal" {
		t.Errorf("surfaces[0] = %+v", surfaces[0])
	}
	if surfaces[1].Surface != "website" || surfaces[1].PathPrefix != "/site" {
		t.Errorf("surfaces[1] = %+v", surfaces[1])
	}
}

// A plugin that declares nothing still emits an empty array, not null — the
// same reasoning DeclaredPermissions/DeclaredRoles already follow, so
// Identity's decoder never needs a null-vs-array special case.
func TestBuildManifest_EmptyDomainSurfacesIsNotNull(t *testing.T) {
	p := New(Config{Name: "schoolyze", Version: "0.1.0"})
	m := p.buildManifest()
	surfaces, ok := m["domain_surfaces"].([]DomainSurface)
	if !ok {
		t.Fatalf("domain_surfaces has type %T, want []DomainSurface", m["domain_surfaces"])
	}
	if surfaces == nil {
		t.Error("domain_surfaces is nil, want a non-nil empty slice")
	}
}
