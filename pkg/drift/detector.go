package drift

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// defaultBaselineEnv is the reference environment used when Config does not name one.
const defaultBaselineEnv = "prod"

// Detector compares environment bundles against a canonical baseline bundle.
type Detector struct {
	cfg     Config
	nowFunc func() time.Time
}

// NewDetector builds a Detector with the supplied configuration, applying defaults.
func NewDetector(cfg Config) *Detector {
	if cfg.BaselineEnvironment == "" {
		cfg.BaselineEnvironment = defaultBaselineEnv
	}
	return &Detector{cfg: cfg, nowFunc: time.Now}
}

// Compare evaluates one target bundle against the baseline and returns a Report.
// The baseline itself always yields an empty finding list because it is the
// reference every other environment is measured against.
func (d *Detector) Compare(baseline, target *Bundle) (*Report, error) {
	started := d.nowFunc()
	if baseline == nil {
		return nil, fmt.Errorf("baseline bundle is required")
	}
	if target == nil {
		return nil, fmt.Errorf("target bundle is required")
	}

	ignore := buildIgnoreSet(d.cfg.DefaultIgnoreKeys, target.IgnoreKeys)
	baselineIgnore := buildIgnoreSet(d.cfg.DefaultIgnoreKeys, baseline.IgnoreKeys)

	baselinePolicies := indexPolicies(baseline.Policies)
	targetPolicies := indexPolicies(target.Policies)
	baselineExemptions := indexExemptions(baseline.Exemptions)

	findings := make([]Finding, 0)

	findings = append(findings, d.comparePolicies(
		baseline, target, baselinePolicies, targetPolicies, baselineIgnore, ignore)...)
	findings = append(findings, d.compareExemptions(
		baseline, target, baselineExemptions)...)

	baselineFingerprint, err := fingerprintBundle(baseline, baselineIgnore)
	if err != nil {
		return nil, err
	}
	targetFingerprint, err := fingerprintBundle(target, ignore)
	if err != nil {
		return nil, err
	}

	finished := d.nowFunc()
	report := &Report{
		Environment:         target.Environment,
		BaselineEnvironment: baseline.Environment,
		BundleFingerprint:   targetFingerprint,
		BaselineFingerprint: baselineFingerprint,
		DetectedAt:          finished,
		Findings:            dedupe(findings),
		Stats: Stats{
			PoliciesCompared:   len(baseline.Policies),
			ExemptionsCompared: len(baseline.Exemptions),
			DriftCount:         len(findings),
			ScanDuration:       finished.Sub(started),
		},
	}
	return report, nil
}

func (d *Detector) comparePolicies(
	baseline, target *Bundle,
	baselinePolicies, targetPolicies map[string]Policy,
	baselineIgnore, targetIgnore map[string]bool,
) []Finding {
	findings := make([]Finding, 0)
	policyIDs := make([]string, 0, len(baselinePolicies))
	for id := range baselinePolicies {
		policyIDs = append(policyIDs, id)
	}
	sort.Strings(policyIDs)

	for _, id := range policyIDs {
		expected := baselinePolicies[id]
		actual, present := targetPolicies[id]
		if !present {
			findings = append(findings, d.finding(
				DriftMissingPolicy, SeverityHigh, target.Environment, id, "",
				fmt.Sprintf("policy %q required by baseline %q is missing in %q",
					id, baseline.Environment, target.Environment),
				"policy present and enforced", "policy absent", 1.0))
			continue
		}
		if expected.Enforced && !actual.Enforced {
			findings = append(findings, d.finding(
				DriftEnforcementDisabled, SeverityHigh, target.Environment, id, "",
				fmt.Sprintf("policy %q is enforced in %q but disabled in %q",
					id, baseline.Environment, target.Environment),
				"enforced=true", "enforced=false", 1.0))
		}
		expectedFingerprint, err := fingerprintPolicy(expected, baselineIgnore)
		if err != nil {
			continue
		}
		actualFingerprint, err := fingerprintPolicy(actual, targetIgnore)
		if err != nil {
			continue
		}
		if expectedFingerprint != actualFingerprint {
			findings = append(findings, d.finding(
				DriftPolicyContent, SeverityMedium, target.Environment, id, "",
				fmt.Sprintf("policy %q content differs between %q and %q",
					id, baseline.Environment, target.Environment),
				expectedFingerprint, actualFingerprint, 0.99))
		}
	}

	extraIDs := make([]string, 0)
	for id := range targetPolicies {
		if _, known := baselinePolicies[id]; !known {
			extraIDs = append(extraIDs, id)
		}
	}
	sort.Strings(extraIDs)
	for _, id := range extraIDs {
		findings = append(findings, d.finding(
			DriftExtraPolicy, SeverityLow, target.Environment, id, "",
			fmt.Sprintf("policy %q exists in %q but not in baseline %q",
				id, target.Environment, baseline.Environment),
			"policy absent", "policy present", 0.95))
	}
	return findings
}

func (d *Detector) compareExemptions(
	baseline, target *Bundle, baselineExemptions map[string]Exemption,
) []Finding {
	findings := make([]Finding, 0)
	exemptionsAllowed := d.cfg.ExemptionAllowedEnvs[target.Environment]

	exemptionIDs := make([]string, 0, len(target.Exemptions))
	for _, exemption := range target.Exemptions {
		exemptionIDs = append(exemptionIDs, exemption.ID)
	}
	sort.Strings(exemptionIDs)

	for _, id := range exemptionIDs {
		exemption := target.Exemptions[lookupIndex(target.Exemptions, id)]
		managed, isManaged := baselineExemptions[id]

		appliesHere := containsEnv(exemption.Environments, target.Environment)
		if !exemptionsAllowed && appliesHere {
			findings = append(findings, d.finding(
				DriftExemptionLeak, SeverityHigh, target.Environment,
				exemption.PolicyID, exemption.ID,
				fmt.Sprintf("exemption %q for policy %q is active in %q where exemptions are forbidden",
					exemption.ID, exemption.PolicyID, target.Environment),
				"no exemptions in restricted environment",
				fmt.Sprintf("exemption scope includes %q", target.Environment), 1.0))
		}

		if !isManaged {
			findings = append(findings, d.finding(
				DriftExemptionUnmanaged, SeverityMedium, target.Environment,
				exemption.PolicyID, exemption.ID,
				fmt.Sprintf("exemption %q in %q has no counterpart in baseline %q",
					exemption.ID, target.Environment, baseline.Environment),
				"exemption approved in baseline", "unmanaged exemption", 0.98))
			continue
		}

		if expanded := scopeDifference(managed.Environments, exemption.Environments); len(expanded) > 0 {
			findings = append(findings, d.finding(
				DriftExemptionScopeExpanded, SeverityHigh, target.Environment,
				exemption.PolicyID, exemption.ID,
				fmt.Sprintf("exemption %q scope expanded to %s beyond baseline approval",
					exemption.ID, strings.Join(expanded, ", ")),
				strings.Join(managed.Environments, ","),
				strings.Join(exemption.Environments, ","), 1.0))
		}

		if d.cfg.ExpiredExemptionIsDrift && exemption.ExpiresAt != nil &&
			d.nowFunc().UTC().After(exemption.ExpiresAt.UTC()) {
			findings = append(findings, d.finding(
				DriftExemptionExpired, SeverityMedium, target.Environment,
				exemption.PolicyID, exemption.ID,
				fmt.Sprintf("exemption %q expired at %s",
					exemption.ID, exemption.ExpiresAt.UTC().Format(time.RFC3339)),
				"active exemption", "expired exemption", 1.0))
		}
	}
	return findings
}

func containsEnv(environments []string, wanted string) bool {
	for _, environment := range environments {
		if environment == wanted {
			return true
		}
	}
	return false
}

func (d *Detector) finding(
	driftType DriftType, severity Severity, environment, policyID, exemptionID,
	message, expected, actual string, confidence float64,
) Finding {
	dedupKey := strings.Join([]string{
		string(driftType), environment, policyID, exemptionID,
	}, "|")
	digest := sha256.Sum256([]byte(dedupKey))
	return Finding{
		ID:                  hex.EncodeToString(digest[:16]),
		DedupKey:            dedupKey,
		Type:                driftType,
		Severity:            severity,
		Environment:         environment,
		BaselineEnvironment: d.cfg.BaselineEnvironment,
		PolicyID:            policyID,
		ExemptionID:         exemptionID,
		Message:             message,
		Expected:            expected,
		Actual:              actual,
		Confidence:          confidence,
		DetectedAt:          d.nowFunc(),
	}
}

func indexPolicies(policies []Policy) map[string]Policy {
	indexed := make(map[string]Policy, len(policies))
	for _, policy := range policies {
		indexed[policy.ID] = policy
	}
	return indexed
}

func indexExemptions(exemptions []Exemption) map[string]Exemption {
	indexed := make(map[string]Exemption, len(exemptions))
	for _, exemption := range exemptions {
		indexed[exemption.ID] = exemption
	}
	return indexed
}

func lookupIndex(exemptions []Exemption, id string) int {
	for index := range exemptions {
		if exemptions[index].ID == id {
			return index
		}
	}
	return -1
}

// scopeDifference returns environments present in target but absent in approved.
func scopeDifference(approved, target []string) []string {
	allowed := make(map[string]bool, len(approved))
	for _, env := range approved {
		allowed[env] = true
	}
	expanded := make([]string, 0)
	seen := make(map[string]bool)
	for _, env := range target {
		if !allowed[env] && !seen[env] {
			expanded = append(expanded, env)
			seen[env] = true
		}
	}
	sort.Strings(expanded)
	return expanded
}

// dedupe collapses repeated findings on the same stable dedup key, keeping the
// earliest occurrence. Deterministic ordering keeps output reproducible.
func dedupe(findings []Finding) []Finding {
	seen := make(map[string]bool, len(findings))
	unique := make([]Finding, 0, len(findings))
	for _, finding := range findings {
		if seen[finding.DedupKey] {
			continue
		}
		seen[finding.DedupKey] = true
		unique = append(unique, finding)
	}
	sort.Slice(unique, func(i, j int) bool {
		return unique[i].DedupKey < unique[j].DedupKey
	})
	return unique
}
