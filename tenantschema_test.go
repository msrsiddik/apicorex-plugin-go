package plugin

import "testing"

// The same cases apicorex/internal/manifest and apicorex-identity's
// internal/tenantschema pin. They are the contract between three
// implementations of one rule, and if any drifts, all three tests fail — which
// is the only warning any of those repos gets before a plugin starts reading a
// schema it never migrated.
func TestSchemaFor(t *testing.T) {
	cases := []struct{ base, plugin, want string }{
		{"tenant_acme", "schoolyze", "tenant_acme__schoolyze"},
		{"tenant_acme", "accounting", "tenant_acme__accounting"},
		{"tenant_ji_school", "schoolyze", "tenant_ji_school__schoolyze"},
		{"", "schoolyze", ""},
		{"tenant_acme", "", "tenant_acme"},
	}
	for _, c := range cases {
		if got := SchemaFor(c.base, c.plugin); got != c.want {
			t.Fatalf("SchemaFor(%q,%q) = %q, want %q", c.base, c.plugin, got, c.want)
		}
	}
}

func TestSchemaForTruncatesDeterministically(t *testing.T) {
	base := "tenant_a_very_long_institution_slug_that_goes_on_and_on_forever"
	got := SchemaFor(base, "schoolyze")
	if len(got) > maxIdentifier {
		t.Fatalf("got %d bytes (%q), Postgres truncates past %d", len(got), got, maxIdentifier)
	}
	if again := SchemaFor(base, "schoolyze"); again != got {
		t.Fatalf("not deterministic")
	}
	if other := SchemaFor(base, "accounting"); other == got {
		t.Fatalf("two plugins collapsed onto %q", got)
	}
}
