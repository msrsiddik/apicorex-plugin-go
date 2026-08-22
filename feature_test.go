package plugin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// The plugin runtime's half of module gating: what reaches Identity in the
// manifest, and what a route does with the header Core sends back.

func featureCtx(header string) *gin.Context {
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/fees", nil)
	if header != "" {
		c.Request.Header.Set(HeaderFeatures, header)
	}
	return c
}

// Declarations must survive into the manifest — it is the only thing Identity
// ever sees, so a feature missing here can never be packaged.
func TestManifest_CarriesDeclaredFeatures(t *testing.T) {
	p := New(Config{Name: "schoolyze"})
	no := false
	p.DeclareFeatures(
		DeclaredFeature{Key: "fees", Label: "Fees", Group: "Finance"},
		DeclaredFeature{Key: "online_payment", Label: "Online payment", DefaultEnabled: &no},
	)

	raw, err := json.Marshal(p.buildManifest()["features"])
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got []DeclaredFeature
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("manifest carries %d features, want 2", len(got))
	}
	// An omitted default must stay omitted rather than becoming false: Identity
	// reads "not stated" as on, which is what keeps an existing deployment
	// unchanged when a plugin first declares its modules.
	if got[0].DefaultEnabled != nil {
		t.Errorf("fees default_enabled = %v, want omitted", *got[0].DefaultEnabled)
	}
	if got[1].DefaultEnabled == nil || *got[1].DefaultEnabled {
		t.Error("online_payment should be explicitly off")
	}
}

// A plugin declaring nothing still emits an array, not null — Identity decodes
// it as one.
func TestManifest_FeaturesAreNeverNull(t *testing.T) {
	p := New(Config{Name: "schoolyze"})
	raw, err := json.Marshal(p.buildManifest()["features"])
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(raw) != "[]" {
		t.Errorf("features = %s, want []", raw)
	}
}

// Keys are qualified with the plugin's own name, so one plugin cannot read
// another's modules by sharing a key.
func TestHasFeature_ScopedToThisPlugin(t *testing.T) {
	p := New(Config{Name: "schoolyze"})
	c := featureCtx("schoolyze:fees,zumopos:reports")

	if !p.HasFeature(c, "fees") {
		t.Error("own module not found")
	}
	if p.HasFeature(c, "reports") {
		t.Error("another plugin's module was read as this plugin's")
	}
}

// RequireFeature answers 404, not 403: a module an institution does not have
// should look like it does not exist. A 403 would tell anyone probing exactly
// which modules sit on the other side.
func TestRequireFeature_ClosedSectionLooksAbsent(t *testing.T) {
	p := New(Config{Name: "schoolyze"})
	c := featureCtx("schoolyze:exams")
	w := httptest.NewRecorder()
	c.Writer = gin.CreateTestContextOnly(w, gin.New()).Writer

	p.RequireFeature("fees")(c)

	if !c.IsAborted() {
		t.Fatal("request was not aborted")
	}
	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", w.Code)
	}
	if body := w.Body.String(); body == "" {
		t.Error("no body; a bare status leaves a client nothing to decode")
	}
}

func TestRequireFeature_AllowsAnEnabledModule(t *testing.T) {
	p := New(Config{Name: "schoolyze"})
	c := featureCtx("schoolyze:fees")

	p.RequireFeature("fees")(c)

	if c.IsAborted() {
		t.Error("an enabled module was blocked")
	}
}
