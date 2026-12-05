package baseline

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func timePtr(t time.Time) *time.Time { return &t }

func shared(id, queryID string) Suppression {
	return Suppression{ID: id, QueryID: queryID, Scope: ScopeShared}
}

func writeBaseline(t *testing.T, dir, name string, b *Baseline) string {
	t.Helper()
	data, err := Encode(b)
	if err != nil {
		t.Fatalf("encoding %s: %v", name, err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("writing %s: %v", name, err)
	}
	return path
}

func hasID(set *ResolvedSet, id string) bool {
	for _, s := range set.All() {
		if s.ID == id {
			return true
		}
	}
	return false
}

// Multi-level inheritance chain: A -> B -> C. C must see B's own shared
// entries only; entries B inherited from A must not propagate (one level max).
func TestResolve_MultiLevelInheritanceChain(t *testing.T) {
	a := &Baseline{ProjectID: "proj-a", Suppressions: []Suppression{
		shared("a-shared", "query-a"),
	}}
	b := &Baseline{ProjectID: "proj-b", Inherits: []BaselineRef{{Path: "a.json"}}, Suppressions: []Suppression{
		shared("b-shared", "query-b"),
	}}
	c := &Baseline{ProjectID: "proj-c", Inherits: []BaselineRef{{Path: "b.json"}}, Suppressions: []Suppression{
		{ID: "c-local", QueryID: "query-c"},
	}}

	dir := t.TempDir()
	writeBaseline(t, dir, "a.json", a)
	writeBaseline(t, dir, "b.json", b)
	cPath := writeBaseline(t, dir, "c.json", c)

	// Sanity check the middle link: B inherits A's shared entry.
	_, setB, err := LoadFile(filepath.Join(dir, "b.json"), testNow)
	if err != nil {
		t.Fatal(err)
	}
	if !hasID(setB, "a-shared") || !hasID(setB, "b-shared") {
		t.Fatalf("B should contain a-shared and b-shared, got %v", setB.All())
	}

	// The full chain: C inherits from B only. a-shared must NOT appear,
	// even though B itself inherits it.
	_, setC, err := LoadFile(cPath, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if !hasID(setC, "c-local") {
		t.Error("C lost its local suppression")
	}
	if !hasID(setC, "b-shared") {
		t.Error("C should inherit B's own shared suppression")
	}
	if hasID(setC, "a-shared") {
		t.Error("A's suppression leaked across two inheritance levels")
	}
	for _, s := range setC.All() {
		if s.ID == "b-shared" && s.InheritedFrom != "proj-b" {
			t.Errorf("inherited row should record source proj-b, got %q", s.InheritedFrom)
		}
	}
}

// A persisted baseline may already contain resolved (InheritedFrom != "")
// rows; those must never be re-inherited by a downstream project.
func TestResolve_PersistedInheritedRowsNotReInherited(t *testing.T) {
	parent := &Baseline{ProjectID: "proj-parent", Suppressions: []Suppression{
		{ID: "foreign", QueryID: "query-x", Scope: ScopeShared, InheritedFrom: "proj-grandparent"},
		shared("own-shared", "query-y"),
	}}
	child := &Baseline{ProjectID: "proj-child"}

	set := Resolve(child, []*Baseline{parent}, testNow)
	if hasID(set, "foreign") {
		t.Error("row already inherited by parent must not be re-inherited")
	}
	if !hasID(set, "own-shared") {
		t.Error("parent's own shared row should be inherited")
	}
}

// Scope = project: entries stay local and are never inherited.
func TestResolve_ProjectScopeStaysLocal(t *testing.T) {
	parent := &Baseline{ProjectID: "proj-parent", Suppressions: []Suppression{
		{ID: "local-only", QueryID: "query-a", Scope: ScopeProject},
		{ID: "defaulted", QueryID: "query-b"}, // empty scope defaults to project
		shared("shared", "query-c"),
	}}
	if err := parent.normalize(); err != nil {
		t.Fatal(err)
	}
	child := &Baseline{ProjectID: "proj-child"}

	set := Resolve(child, []*Baseline{parent}, testNow)
	if set.Len() != 1 || !hasID(set, "shared") {
		t.Fatalf("only the shared row should be inherited, got %v", set.All())
	}

	// ...while the parent's own resolved set keeps everything.
	ownSet := Resolve(parent, nil, testNow)
	if ownSet.Len() != 3 {
		t.Fatalf("parent should keep all its rows, got %d", ownSet.Len())
	}
}

// Cross-project movement requires an explicit copy via Import.
func TestImport_ExplicitCrossProjectCopy(t *testing.T) {
	src := Suppression{
		ID:            "src-1",
		QueryID:       "query-a",
		SimilarityID:  "sim-1",
		Scope:         ScopeShared,
		InheritedFrom: "proj-elsewhere",
		ExpiresAt:     timePtr(testNow.Add(24 * time.Hour)),
		Reason:        "accepted risk",
	}
	dst := &Baseline{ProjectID: "proj-dst"}
	copied, err := dst.Import(src)
	if err != nil {
		t.Fatal(err)
	}
	if copied.Scope != ScopeProject {
		t.Errorf("copied suppression must be project-scoped, got %q", copied.Scope)
	}
	if copied.InheritedFrom != "" {
		t.Errorf("copied suppression must not keep an inheritance source, got %q", copied.InheritedFrom)
	}
	if copied.ExpiresAt == nil || !copied.ExpiresAt.Equal(*src.ExpiresAt) {
		t.Error("copy must preserve the expiry so lapsed suppressions cannot be revived")
	}
	if copied.ID == "" || copied.ID == src.ID {
		t.Errorf("copy should get a fresh derived ID, got %q", copied.ID)
	}
	// The copy is project-scoped, so it cannot travel further by inheritance.
	grandchild := &Baseline{ProjectID: "proj-grandchild"}
	set := Resolve(grandchild, []*Baseline{dst}, testNow)
	if set.Len() != 0 {
		t.Error("explicitly copied suppression must not become inheritable")
	}
}

// Expired suppressions are dropped from the resolved set at load time.
func TestResolve_Expiry(t *testing.T) {
	b := &Baseline{ProjectID: "proj-a", Suppressions: []Suppression{
		{ID: "expired", QueryID: "query-a", ExpiresAt: timePtr(testNow.Add(-time.Hour))},
		{ID: "expires-now", QueryID: "query-b", ExpiresAt: timePtr(testNow)},
		{ID: "valid", QueryID: "query-c", ExpiresAt: timePtr(testNow.Add(time.Hour))},
		{ID: "no-expiry", QueryID: "query-d"},
	}}
	if err := b.normalize(); err != nil {
		t.Fatal(err)
	}
	set := Resolve(b, nil, testNow)
	if set.Len() != 2 || !hasID(set, "valid") || !hasID(set, "no-expiry") {
		t.Fatalf("expected only valid and no-expiry rows, got %v", set.All())
	}
	if set.IsSuppressed(Finding{QueryID: "query-a"}) {
		t.Error("expired suppression must not match")
	}
}

// Matching semantics: similarityID pin, queryID+file wildcarding.
func TestResolvedSet_Match(t *testing.T) {
	b := &Baseline{ProjectID: "proj-a", Suppressions: []Suppression{
		{ID: "by-sim", SimilarityID: "sim-1"},
		{ID: "by-query-file", QueryID: "query-a", FileName: "main.tf"},
		{ID: "by-query", QueryID: "query-b"},
	}}
	if err := b.normalize(); err != nil {
		t.Fatal(err)
	}
	set := Resolve(b, nil, testNow)

	cases := []struct {
		name    string
		finding Finding
		wantID  string
	}{
		{"similarity pin", Finding{QueryID: "query-z", SimilarityID: "sim-1"}, "by-sim"},
		{"query and file", Finding{QueryID: "query-a", FileName: "main.tf"}, "by-query-file"},
		{"query wrong file", Finding{QueryID: "query-a", FileName: "other.tf"}, ""},
		{"query wildcard", Finding{QueryID: "query-b", FileName: "any.tf"}, "by-query"},
		{"no match", Finding{QueryID: "query-c"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := set.Match(tc.finding)
			if tc.wantID == "" {
				if ok {
					t.Fatalf("expected no match, got %v", got)
				}
				return
			}
			if !ok || got.ID != tc.wantID {
				t.Fatalf("expected %s, got %v (ok=%v)", tc.wantID, got, ok)
			}
		})
	}
}

// Local rows shadow inherited rows with the same ID.
func TestResolve_LocalShadowsInherited(t *testing.T) {
	parent := &Baseline{ProjectID: "proj-parent", Suppressions: []Suppression{
		shared("dup", "query-a"),
	}}
	child := &Baseline{ProjectID: "proj-child", Suppressions: []Suppression{
		{ID: "dup", QueryID: "query-b"},
	}}
	if err := child.normalize(); err != nil {
		t.Fatal(err)
	}
	set := Resolve(child, []*Baseline{parent}, testNow)
	if set.Len() != 1 {
		t.Fatalf("duplicate ID should be deduplicated, got %v", set.All())
	}
	if got := set.All()[0]; got.InheritedFrom != "" || got.QueryID != "query-b" {
		t.Errorf("local row should win, got %+v", got)
	}
}

// Inheritance cycles cannot occur because parents are never resolved
// recursively; loading A<->B must terminate with one level each.
func TestResolve_InheritanceCycleTerminates(t *testing.T) {
	dir := t.TempDir()
	a := &Baseline{ProjectID: "proj-a", Inherits: []BaselineRef{{Path: "b.json"}}, Suppressions: []Suppression{
		shared("a-shared", "query-a"),
	}}
	b := &Baseline{ProjectID: "proj-b", Inherits: []BaselineRef{{Path: "a.json"}}, Suppressions: []Suppression{
		shared("b-shared", "query-b"),
	}}
	aPath := writeBaseline(t, dir, "a.json", a)
	writeBaseline(t, dir, "b.json", b)

	_, set, err := LoadFile(aPath, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if !hasID(set, "a-shared") || !hasID(set, "b-shared") {
		t.Fatalf("cycle should resolve to one level, got %v", set.All())
	}
}
