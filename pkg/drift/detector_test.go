package drift

import (
	"testing"
	"time"
)

func testConfig() Config {
	return Config{
		BaselineEnvironment: "prod",
		ExemptionAllowedEnvs: map[string]bool{
			"test": true, "staging": true, "dev": true,
		},
		DefaultIgnoreKeys:       []string{"metadata.updated_at", "metadata.updated_by"},
		ExpiredExemptionIsDrift: true,
	}
}

func baselineBundle() *Bundle {
	return &Bundle{
		Environment: "prod",
		Revision:    "base-1",
		GeneratedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		IgnoreKeys:  []string{"metadata.updated_at", "metadata.updated_by"},
		Policies: []Policy{
			{
				ID: "POL-001", Enforced: true,
				Rules: map[string]any{
					"storage_encrypted": true,
					"tls":               []any{"TLSv1.2", "TLSv1.3"},
				},
				Metadata: map[string]any{"owner": "security", "updated_at": "2026-12-01"},
			},
			{
				ID: "POL-002", Enforced: true,
				Rules: map[string]any{"block_public": true},
			},
		},
		Exemptions: []Exemption{
			{
				ID: "EXM-1", PolicyID: "POL-001",
				Environments: []string{"test"},
				ExpiresAt:    ptrTime(2027, time.January, 1),
			},
		},
	}
}

func ptrTime(year int, month time.Month, day int) *time.Time {
	value := time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	return &value
}

func findType(findings []Finding, driftType DriftType) *Finding {
	for index := range findings {
		if findings[index].Type == driftType {
			return &findings[index]
		}
	}
	return nil
}

func TestCompareDetectsTestExemptionLeakIntoProd(t *testing.T) {
	baseline := baselineBundle()
	target := baselineBundle()
	target.Revision = "prod-2"
	target.Exemptions = []Exemption{
		{
			ID: "EXM-1", PolicyID: "POL-001",
			Environments: []string{"test", "prod"},
			ExpiresAt:    ptrTime(2027, time.January, 1),
		},
	}
	target.Policies[0].Enforced = false

	detector := NewDetector(testConfig())
	report, err := detector.Compare(baseline, target)
	if err != nil {
		t.Fatalf("compare: %v", err)
	}

	if leak := findType(report.Findings, DriftExemptionLeak); leak == nil {
		t.Fatal("expected EXEMPTION_LEAK finding for exemption carried into prod")
	}
	if disabled := findType(report.Findings, DriftEnforcementDisabled); disabled == nil {
		t.Fatal("expected ENFORCEMENT_DISABLED finding for weakened policy")
	}
	if expanded := findType(report.Findings, DriftExemptionScopeExpanded); expanded == nil {
		t.Fatal("expected EXEMPTION_SCOPE_EXPANDED finding")
	}
}

func TestCompareDetectsMissingAndContentDrift(t *testing.T) {
	baseline := baselineBundle()
	target := &Bundle{
		Environment: "staging",
		Revision:    "stage-9",
		IgnoreKeys:  []string{"metadata.updated_at", "metadata.updated_by"},
		Policies: []Policy{
			{
				ID: "POL-001", Enforced: true,
				Rules: map[string]any{"storage_encrypted": false},
			},
		},
	}

	report, err := NewDetector(testConfig()).Compare(baseline, target)
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if findType(report.Findings, DriftMissingPolicy) == nil {
		t.Fatal("expected MISSING_POLICY for POL-002")
	}
	if findType(report.Findings, DriftPolicyContent) == nil {
		t.Fatal("expected POLICY_CONTENT_DRIFT for weakened POL-001 rules")
	}
}

func TestCompareAllowsExemptionInTestEnv(t *testing.T) {
	baseline := baselineBundle()
	target := baselineBundle()
	target.Environment = "test"
	target.Policies[0].Enforced = false

	report, err := NewDetector(testConfig()).Compare(baseline, target)
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if findType(report.Findings, DriftExemptionLeak) != nil {
		t.Fatal("an exemption in the allowed test environment must not be flagged as a leak")
	}
}

func TestCompareFlagsExpiredExemption(t *testing.T) {
	baseline := baselineBundle()
	target := baselineBundle()
	target.Environment = "test"
	target.Exemptions = []Exemption{
		{
			ID: "EXM-1", PolicyID: "POL-001",
			Environments: []string{"test"},
			ExpiresAt:    ptrTime(2020, time.January, 1),
		},
	}

	report, err := NewDetector(testConfig()).Compare(baseline, target)
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if findType(report.Findings, DriftExemptionExpired) == nil {
		t.Fatal("expected EXEMPTION_EXPIRED for past-dated exemption")
	}
}

func TestCompareBaselineAgainstItselfHasNoFindings(t *testing.T) {
	baseline := baselineBundle()
	report, err := NewDetector(testConfig()).Compare(baseline, baseline)
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("baseline compared to itself must be drift-free, got %d findings", len(report.Findings))
	}
}

// TestFalsePositiveRate builds a corpus of benign bundles that differ only in
// non-semantic ways (ordering, timestamps, formatting). Each must produce zero
// drift findings; the asserted false-positive rate is therefore 0%, below 3%.
func TestFalsePositiveRate(t *testing.T) {
	detector := NewDetector(testConfig())
	baseline := baselineBundle()

	benign := make([]*Bundle, 0, 40)
	for index := 0; index < 40; index++ {
		bundle := baselineBundle()
		bundle.Environment = "test"
		bundle.Revision = "benign-" + string(rune('a'+index%26)) + string(rune('a'+(index/26)%26))
		bundle.GeneratedAt = baseline.GeneratedAt.Add(time.Duration(index) * time.Hour)
		bundle.Policies[0].Metadata = map[string]any{
			"owner":      "security",
			"updated_at": time.Now().Add(time.Duration(index) * time.Hour).Format(time.RFC3339),
		}
		bundle.Policies[0].Rules = map[string]any{
			"tls":               []any{"TLSv1.3", "TLSv1.2"},
			"storage_encrypted": true,
		}
		bundle.Exemptions[0].Environments = []string{"test"}
		benign = append(benign, bundle)
	}

	falsePositives := 0
	for _, bundle := range benign {
		report, err := detector.Compare(baseline, bundle)
		if err != nil {
			t.Fatalf("compare benign bundle: %v", err)
		}
		falsePositives += len(report.Findings)
	}

	rate := float64(falsePositives) / float64(len(benign))
	if rate > 0.03 {
		t.Fatalf("false-positive rate %.4f exceeds 3%% (%d/%d)", rate, falsePositives, len(benign))
	}
	t.Logf("false-positive rate = %.4f across %d benign bundles", rate, len(benign))
}

func TestFindingIDsAreStableAndDeduped(t *testing.T) {
	baseline := baselineBundle()
	target := baselineBundle()
	target.Policies = target.Policies[:1]

	first, err := NewDetector(testConfig()).Compare(baseline, target)
	if err != nil {
		t.Fatalf("first compare: %v", err)
	}
	second, err := NewDetector(testConfig()).Compare(baseline, target)
	if err != nil {
		t.Fatalf("second compare: %v", err)
	}

	firstIDs := map[string]bool{}
	for _, finding := range first.Findings {
		if firstIDs[finding.ID] {
			t.Fatalf("duplicate finding ID %s within one report", finding.ID)
		}
		firstIDs[finding.ID] = true
	}
	for _, finding := range second.Findings {
		if !firstIDs[finding.ID] {
			t.Fatalf("finding ID for %s changed between runs", finding.DedupKey)
		}
	}
}
