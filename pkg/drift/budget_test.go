package drift

import (
	"testing"
	"time"
)

func TestBudgetEnforcesOverheadLimit(t *testing.T) {
	baselineCost := 100 * time.Millisecond
	budget := NewBudget(baselineCost)

	cases := []struct {
		name     string
		scanCost time.Duration
		within   bool
	}{
		{"incremental under limit", 10 * time.Millisecond, true},
		{"at limit", 120 * time.Millisecond, true},
		{"just over limit", 121 * time.Millisecond, false},
		{"full parse cost", baselineCost, true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := budget.Within(testCase.scanCost); got != testCase.within {
				t.Fatalf("Within(%s)=%v want %v (ratio %.2f)",
					testCase.scanCost, got, testCase.within, budget.Ratio(testCase.scanCost))
			}
		})
	}
}

func TestBudgetRecordFillsStats(t *testing.T) {
	budget := NewBudget(200 * time.Millisecond)
	stats := Stats{}
	budget.Record(&stats, 100*time.Millisecond, true)

	if !stats.Incremental {
		t.Fatal("expected incremental flag")
	}
	if stats.OverheadRatio != 0.5 {
		t.Fatalf("ratio = %v want 0.5", stats.OverheadRatio)
	}
	if stats.BaselineDuration != 200*time.Millisecond {
		t.Fatalf("baseline duration = %v", stats.BaselineDuration)
	}
}

func TestManifestSignatureDetectsChanges(t *testing.T) {
	base := []FileEntry{
		{Path: "policies/a.json", Size: 100, ModTime: time.Unix(1000, 0)},
		{Path: "policies/b.json", Size: 200, ModTime: time.Unix(2000, 0)},
	}

	reordered := []FileEntry{
		{Path: "policies/b.json", Size: 200, ModTime: time.Unix(2000, 0)},
		{Path: "policies/a.json", Size: 100, ModTime: time.Unix(1000, 0)},
	}
	if ManifestSignature(base) != ManifestSignature(reordered) {
		t.Fatal("manifest signature must be order-independent")
	}

	modified := []FileEntry{
		{Path: "policies/a.json", Size: 101, ModTime: time.Unix(1000, 0)},
		{Path: "policies/b.json", Size: 200, ModTime: time.Unix(2000, 0)},
	}
	if ManifestSignature(base) == ManifestSignature(modified) {
		t.Fatal("a size change must change the manifest signature")
	}

	touched := []FileEntry{
		{Path: "policies/a.json", Size: 100, ModTime: time.Unix(1001, 0)},
		{Path: "policies/b.json", Size: 200, ModTime: time.Unix(2000, 0)},
	}
	if ManifestSignature(base) == ManifestSignature(touched) {
		t.Fatal("a modification time change must change the manifest signature")
	}
}
