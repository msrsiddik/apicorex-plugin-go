package plugin

import (
	"encoding/json"
	"testing"
)

// The manifest must carry a plugin's declared RBAC vocabulary verbatim: it is
// the only channel by which Identity learns which permissions a deployment can
// grant, and a dropped field fails silently (an empty role editor, unseeded
// roles) rather than erroring anywhere.
func TestBuildManifest_CarriesDeclaredVocabulary(t *testing.T) {
	p := New(Config{Name: "schoolyze", Version: "0.1.0"})
	p.DeclarePermissions(
		DeclaredPermission{Permission: "student:read", Description: "View students"},
		DeclaredPermission{Permission: "fee:collect", ResourceGroup: "Fees"},
	)
	p.DeclareRoles(DeclaredRole{
		Slug: "teacher", Name: "Teacher",
		Permissions: []string{"student:read", "attendance:write"},
	})

	raw, err := json.Marshal(p.buildManifest())
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}

	// Decoded with the same shape Identity uses (internal/pluginmgr.manifestJSON).
	var got struct {
		Permissions []struct {
			Permission    string `json:"permission"`
			Description   string `json:"description"`
			ResourceGroup string `json:"resource_group"`
		} `json:"permissions"`
		Roles []struct {
			Slug        string   `json:"slug"`
			Name        string   `json:"name"`
			Permissions []string `json:"permissions"`
		} `json:"roles"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode manifest as Identity does: %v", err)
	}

	if len(got.Permissions) != 2 {
		t.Fatalf("permissions = %d, want 2: %s", len(got.Permissions), raw)
	}
	if got.Permissions[0].Permission != "student:read" {
		t.Errorf("permission[0] = %q, want student:read", got.Permissions[0].Permission)
	}
	if got.Permissions[0].Description != "View students" {
		t.Errorf("description lost: %+v", got.Permissions[0])
	}
	if got.Permissions[1].ResourceGroup != "Fees" {
		t.Errorf("resource_group lost: %+v", got.Permissions[1])
	}

	if len(got.Roles) != 1 {
		t.Fatalf("roles = %d, want 1", len(got.Roles))
	}
	if got.Roles[0].Slug != "teacher" || got.Roles[0].Name != "Teacher" {
		t.Errorf("role identity lost: %+v", got.Roles[0])
	}
	if len(got.Roles[0].Permissions) != 2 {
		t.Errorf("role permissions lost: %+v", got.Roles[0])
	}
}

// A plugin that declares nothing (every plugin today) must still emit arrays,
// not nulls — Identity decodes these as lists, and a null would be a special
// case for no reason.
func TestBuildManifest_EmptyVocabularyIsArrayNotNull(t *testing.T) {
	p := New(Config{Name: "plain", Version: "0.1.0"})
	raw, err := json.Marshal(p.buildManifest())
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, key := range []string{"permissions", "roles"} {
		v, ok := got[key]
		if !ok {
			t.Errorf("manifest missing %q", key)
			continue
		}
		if string(v) != "[]" {
			t.Errorf("%s = %s, want []", key, v)
		}
	}
}
