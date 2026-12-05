package baseline

import (
	"testing"
	"time"
)

// Cleanup removes suppressions pointing at rules that no longer exist.
func TestPrune_UnknownRule(t *testing.T) {
	b := &Baseline{ProjectID: "proj-a", Suppressions: []Suppression{
		{ID: "known", QueryID: "query-a"},
		{ID: "gone", QueryID: "query-deleted"},
		{ID: "sim-only", SimilarityID: "sim-1"}, // no rule reference: kept
	}}
	if err := b.normalize(); err != nil {
		t.Fatal(err)
	}
	known := map[string]struct{}{"query-a": {}}

	removed := b.Prune(testNow, known)
	if len(removed) != 1 || removed[0].Suppression.ID != "gone" || removed[0].Reason != PruneUnknownRule {
		t.Fatalf("expected only 'gone' pruned as unknown-rule, got %v", removed)
	}
	if len(b.Suppressions) != 2 {
		t.Fatalf("expected 2 suppressions left, got %v", b.Suppressions)
	}
	for _, s := range b.Suppressions {
		if s.ID == "gone" {
			t.Error("pruned suppression still present")
		}
	}
}

// Cleanup removes expired suppressions; the expiry boundary is inclusive.
func TestPrune_Expired(t *testing.T) {
	b := &Baseline{ProjectID: "proj-a", Suppressions: []Suppression{
		{ID: "expired", QueryID: "query-a", ExpiresAt: timePtr(testNow.Add(-time.Second))},
		{ID: "expires-now", QueryID: "query-b", ExpiresAt: timePtr(testNow)},
		{ID: "valid", QueryID: "query-c", ExpiresAt: timePtr(testNow.Add(time.Hour))},
		{ID: "no-expiry", QueryID: "query-d"},
	}}
	if err := b.normalize(); err != nil {
		t.Fatal(err)
	}
	removed := b.Prune(testNow, nil)
	if len(removed) != 2 {
		t.Fatalf("expected 2 expired removals, got %v", removed)
	}
	for _, r := range removed {
		if r.Reason != PruneExpired {
			t.Errorf("wrong prune reason: %v", r.Reason)
		}
	}
	if len(b.Suppressions) != 2 {
		t.Fatalf("expected 2 suppressions left, got %v", b.Suppressions)
	}
}

// Inherited rows are owned by their source baseline and survive pruning.
func TestPrune_SkipsInheritedRows(t *testing.T) {
	b := &Baseline{ProjectID: "proj-a", Suppressions: []Suppression{
		{ID: "inherited", QueryID: "query-gone", InheritedFrom: "proj-parent",
			ExpiresAt: timePtr(testNow.Add(-time.Hour))},
		{ID: "local", QueryID: "query-gone"},
	}}
	if err := b.normalize(); err != nil {
		t.Fatal(err)
	}
	removed := b.Prune(testNow, map[string]struct{}{})
	if len(removed) != 1 || removed[0].Suppression.ID != "local" {
		t.Fatalf("only the local row should be pruned, got %v", removed)
	}
	if len(b.Suppressions) != 1 || b.Suppressions[0].ID != "inherited" {
		t.Fatalf("inherited row must survive pruning, got %v", b.Suppressions)
	}
}

// Pruning both expiry and dangling rule references in one pass.
func TestPrune_Combined(t *testing.T) {
	b := &Baseline{ProjectID: "proj-a", Suppressions: []Suppression{
		{ID: "expired-and-gone", QueryID: "query-gone", ExpiresAt: timePtr(testNow.Add(-time.Hour))},
		{ID: "ok", QueryID: "query-a"},
	}}
	if err := b.normalize(); err != nil {
		t.Fatal(err)
	}
	removed := b.Prune(testNow, map[string]struct{}{"query-a": {}})
	if len(removed) != 1 || removed[0].Reason != PruneExpired {
		t.Fatalf("expiry should take precedence in reporting, got %v", removed)
	}
	if len(b.Suppressions) != 1 || b.Suppressions[0].ID != "ok" {
		t.Fatalf("unexpected remainder: %v", b.Suppressions)
	}
}

// Remove deletes local rows by ID and refuses inherited or unknown ones.
func TestRemove(t *testing.T) {
	b := &Baseline{ProjectID: "proj-a", Suppressions: []Suppression{
		{ID: "local", QueryID: "query-a"},
		{ID: "inherited", QueryID: "query-b", InheritedFrom: "proj-parent"},
	}}
	if err := b.normalize(); err != nil {
		t.Fatal(err)
	}
	if err := b.Remove("local"); err != nil {
		t.Fatal(err)
	}
	if len(b.Suppressions) != 1 {
		t.Fatalf("expected 1 suppression left, got %v", b.Suppressions)
	}
	if err := b.Remove("inherited"); err == nil {
		t.Error("removing an inherited row must fail")
	}
	if err := b.Remove("missing"); err != ErrNoSuchSuppression {
		t.Errorf("expected ErrNoSuchSuppression, got %v", err)
	}
}
