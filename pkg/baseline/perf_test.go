package baseline

import (
	"fmt"
	"testing"
	"time"
)

// buildLargeBaselines returns a child baseline plus parents holding a total
// of n suppressions, split between local rows and two inherited parents.
func buildLargeBaselines(n int) (*Baseline, []*Baseline) {
	perParent := n / 4
	local := n - 2*perParent
	child := &Baseline{ProjectID: "proj-child", Suppressions: make([]Suppression, 0, local)}
	for i := 0; i < local; i++ {
		child.Suppressions = append(child.Suppressions, Suppression{
			ID:      fmt.Sprintf("local-%d", i),
			QueryID: fmt.Sprintf("query-%d", i%500),
		})
	}
	parents := make([]*Baseline, 0, 2)
	for p := 0; p < 2; p++ {
		parent := &Baseline{ProjectID: fmt.Sprintf("proj-parent-%d", p), Suppressions: make([]Suppression, 0, perParent)}
		for i := 0; i < perParent; i++ {
			scope := ScopeShared
			if i%3 == 0 {
				scope = ScopeProject
			}
			parent.Suppressions = append(parent.Suppressions, Suppression{
				ID:      fmt.Sprintf("p%d-%d", p, i),
				QueryID: fmt.Sprintf("query-%d", i%500),
				Scope:   scope,
			})
		}
		parents = append(parents, parent)
	}
	return child, parents
}

// Performance gate: resolving scopes for 10k suppressions must stay well
// under 300 ms.
func TestResolve_PerformanceGate(t *testing.T) {
	child, parents := buildLargeBaselines(10000)
	if err := child.normalize(); err != nil {
		t.Fatal(err)
	}
	for _, p := range parents {
		if err := p.normalize(); err != nil {
			t.Fatal(err)
		}
	}

	start := time.Now()
	set := Resolve(child, parents, testNow)
	elapsed := time.Since(start)

	if set.Len() == 0 {
		t.Fatal("resolution produced an empty set")
	}
	const budget = 300 * time.Millisecond
	if elapsed > budget {
		t.Fatalf("scope resolution of 10k suppressions took %v, budget is %v", elapsed, budget)
	}
	t.Logf("resolved %d suppressions into %d effective rows in %v", 10000, set.Len(), elapsed)
}

func BenchmarkResolve_10k(b *testing.B) {
	child, parents := buildLargeBaselines(10000)
	_ = child.normalize()
	for _, p := range parents {
		_ = p.normalize()
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Resolve(child, parents, testNow)
	}
}

func BenchmarkMatch(b *testing.B) {
	child, parents := buildLargeBaselines(10000)
	_ = child.normalize()
	for _, p := range parents {
		_ = p.normalize()
	}
	set := Resolve(child, parents, testNow)
	finding := Finding{QueryID: "query-42", FileName: "main.tf"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		set.IsSuppressed(finding)
	}
}
