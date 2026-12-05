package baseline

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Legacy baselines (bare JSON array) keep loading; every entry becomes a
// project-scoped, non-expiring suppression so old baselines cannot leak
// into new projects.
func TestParse_LegacyFormat(t *testing.T) {
	legacy := `[
		{"queryID": "query-a", "similarityID": "sim-1", "fileName": "main.tf", "line": 12},
		{"queryID": "query-b", "similarityID": "sim-2", "fileName": "vars.tf"}
	]`
	b, err := Parse([]byte(legacy))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Suppressions) != 2 {
		t.Fatalf("expected 2 suppressions, got %d", len(b.Suppressions))
	}
	for _, s := range b.Suppressions {
		if s.Scope != ScopeProject {
			t.Errorf("legacy entry must default to project scope, got %q", s.Scope)
		}
		if s.ExpiresAt != nil {
			t.Errorf("legacy entry must not expire, got %v", s.ExpiresAt)
		}
		if s.ID == "" {
			t.Error("legacy entry should get a derived ID")
		}
	}
	set := Resolve(b, nil, testNow)
	if !set.IsSuppressed(Finding{QueryID: "query-a", SimilarityID: "sim-1", FileName: "main.tf"}) {
		t.Error("legacy suppression should still match its finding")
	}
	// ...but it is project-scoped, so nothing inherits it.
	child := &Baseline{ProjectID: "proj-child"}
	if got := Resolve(child, []*Baseline{b}, testNow); got.Len() != 0 {
		t.Errorf("legacy suppressions must not be inheritable, got %v", got.All())
	}
}

// A v2 document round-trips through Encode/Parse preserving scope,
// inheritance source and expiry.
func TestRoundTrip_StructuredFormat(t *testing.T) {
	original := &Baseline{
		ProjectID: "proj-a",
		Inherits:  []BaselineRef{{ProjectID: "proj-parent", Path: "../parent/baseline.json"}},
		Suppressions: []Suppression{
			{ID: "s1", QueryID: "query-a", Scope: ScopeShared, Reason: "accepted"},
			{ID: "s2", QueryID: "query-b", ExpiresAt: timePtr(testNow)},
			{ID: "s3", QueryID: "query-c", InheritedFrom: "proj-parent"},
		},
	}
	data, err := Encode(original)
	if err != nil {
		t.Fatal(err)
	}
	var probe map[string]interface{}
	if err := json.Unmarshal(data, &probe); err != nil {
		t.Fatal(err)
	}
	if probe["version"] != float64(FormatVersion) {
		t.Errorf("encoded version should be %d, got %v", FormatVersion, probe["version"])
	}

	decoded, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.ProjectID != "proj-a" || len(decoded.Inherits) != 1 || len(decoded.Suppressions) != 3 {
		t.Fatalf("round trip lost data: %+v", decoded)
	}
	if decoded.Suppressions[0].Scope != ScopeShared {
		t.Errorf("scope not preserved: %q", decoded.Suppressions[0].Scope)
	}
	if decoded.Suppressions[1].ExpiresAt == nil || !decoded.Suppressions[1].ExpiresAt.Equal(testNow) {
		t.Errorf("expiry not preserved: %v", decoded.Suppressions[1].ExpiresAt)
	}
	if decoded.Suppressions[2].InheritedFrom != "proj-parent" {
		t.Errorf("inheritance source not preserved: %q", decoded.Suppressions[2].InheritedFrom)
	}
}

// Encoding a legacy baseline upgrades it to the structured format.
func TestEncode_UpgradesLegacy(t *testing.T) {
	b, err := Parse([]byte(`[{"queryID":"query-a","similarityID":"sim-1"}]`))
	if err != nil {
		t.Fatal(err)
	}
	data, err := Encode(b)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"version": 2`) {
		t.Errorf("legacy baseline should be upgraded on save, got %s", data)
	}
}

// Invalid documents are rejected with useful errors.
func TestParse_Invalid(t *testing.T) {
	cases := map[string]string{
		"empty":          ``,
		"bad json":       `{`,
		"future version": `{"version": 99, "suppressions": []}`,
		"no criteria":    `{"suppressions": [{"id": "x"}]}`,
		"bad scope":      `{"suppressions": [{"id": "x", "queryID": "q", "scope": "global"}]}`,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(doc)); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

// LoadFile resolves inherits paths relative to the baseline's directory.
func TestLoadFile_RelativeInherits(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "nested")
	if err := os.Mkdir(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	writeBaseline(t, dir, "parent.json", &Baseline{ProjectID: "proj-parent", Suppressions: []Suppression{
		shared("shared-1", "query-a"),
	}})
	childPath := writeBaseline(t, sub, "child.json", &Baseline{
		ProjectID: "proj-child",
		Inherits:  []BaselineRef{{Path: "../parent.json"}},
	})
	_, set, err := LoadFile(childPath, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if !hasID(set, "shared-1") {
		t.Fatalf("relative inherits path not resolved: %v", set.All())
	}
}

// SaveFile persists a pruned baseline that still parses.
func TestSaveFile_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")
	b := &Baseline{ProjectID: "proj-a"}
	if _, err := b.AddSuppression(Suppression{QueryID: "query-a", Scope: ScopeShared}); err != nil {
		t.Fatal(err)
	}
	if err := SaveFile(b, path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("baseline file should be private, got %v", info.Mode().Perm())
	}
	loaded, set, err := LoadFile(path, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ProjectID != "proj-a" || set.Len() != 1 {
		t.Fatalf("saved baseline did not reload: %+v", loaded)
	}
}
