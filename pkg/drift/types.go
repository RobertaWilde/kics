package drift

import "time"

// DriftType enumerates the kinds of policy drift the detector recognizes.
type DriftType string

const (
	// DriftMissingPolicy means a baseline policy is absent from the target environment.
	DriftMissingPolicy DriftType = "MISSING_POLICY"
	// DriftExtraPolicy means the target environment runs a policy unknown to the baseline.
	DriftExtraPolicy DriftType = "EXTRA_POLICY"
	// DriftPolicyContent means the same policy has semantically different rules.
	DriftPolicyContent DriftType = "POLICY_CONTENT_DRIFT"
	// DriftEnforcementDisabled means an enforced baseline policy is disabled in the target.
	DriftEnforcementDisabled DriftType = "ENFORCEMENT_DISABLED"
	// DriftExemptionLeak means an exemption exists in an environment where exemptions are forbidden.
	DriftExemptionLeak DriftType = "EXEMPTION_LEAK"
	// DriftExemptionScopeExpanded means an exemption covers more environments than the baseline allows.
	DriftExemptionScopeExpanded DriftType = "EXEMPTION_SCOPE_EXPANDED"
	// DriftExemptionExpired means an exemption is past its approved expiry time.
	DriftExemptionExpired DriftType = "EXEMPTION_EXPIRED"
	// DriftExemptionUnmanaged means the exemption has no counterpart in the baseline bundle.
	DriftExemptionUnmanaged DriftType = "EXEMPTION_UNMANAGED"
)

// Severity describes the compliance impact of a finding.
type Severity string

const (
	SeverityHigh   Severity = "HIGH"
	SeverityMedium Severity = "MEDIUM"
	SeverityLow    Severity = "LOW"
)

// Policy is a single policy-as-code document in a bundle.
type Policy struct {
	ID       string         `json:"id"`
	Name     string         `json:"name,omitempty"`
	Enforced bool           `json:"enforced"`
	Rules    map[string]any `json:"rules,omitempty"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

// Exemption is an approved exception to one policy, scoped to environments.
type Exemption struct {
	ID            string     `json:"id"`
	PolicyID      string     `json:"policy_id"`
	Environments  []string   `json:"environments"`
	Justification string     `json:"justification,omitempty"`
	ApprovedBy    string     `json:"approved_by,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
}

// Bundle is the complete policy set deployed in one environment.
type Bundle struct {
	Environment string      `json:"environment"`
	Revision    string      `json:"revision"`
	GeneratedAt time.Time   `json:"generated_at"`
	Policies    []Policy    `json:"policies"`
	Exemptions  []Exemption `json:"exemptions"`
	// IgnoreKeys lists volatile JSON paths (for example "metadata.updated_at")
	// that must not participate in drift comparison.
	IgnoreKeys []string `json:"ignore_keys,omitempty"`
}

// Finding is one confirmed drift between a target environment and the baseline.
type Finding struct {
	ID                  string    `json:"id"`
	DedupKey            string    `json:"dedup_key"`
	Type                DriftType `json:"type"`
	Severity            Severity  `json:"severity"`
	Environment         string    `json:"environment"`
	BaselineEnvironment string    `json:"baseline_environment"`
	PolicyID            string    `json:"policy_id,omitempty"`
	ExemptionID         string    `json:"exemption_id,omitempty"`
	Message             string    `json:"message"`
	Expected            string    `json:"expected,omitempty"`
	Actual              string    `json:"actual,omitempty"`
	Confidence          float64   `json:"confidence"`
	// ChangeOccurredAt is when the source change happened, when known.
	ChangeOccurredAt time.Time `json:"change_occurred_at,omitempty"`
	DetectedAt       time.Time `json:"detected_at"`
}

// Stats summarizes a single comparison.
type Stats struct {
	PoliciesCompared   int           `json:"policies_compared"`
	ExemptionsCompared int           `json:"exemptions_compared"`
	DriftCount         int           `json:"drift_count"`
	ScanDuration       time.Duration `json:"scan_duration"`
	// BaselineDuration is the measured cost of a full parse of the bundle.
	BaselineDuration time.Duration `json:"baseline_duration"`
	// OverheadRatio is ScanDuration divided by BaselineDuration, when both are known.
	OverheadRatio float64 `json:"overhead_ratio"`
	// Incremental is true when the bundle was unchanged and full parsing was skipped.
	Incremental bool `json:"incremental"`
}

// Report is the output of one environment comparison.
type Report struct {
	Environment         string    `json:"environment"`
	BaselineEnvironment string    `json:"baseline_environment"`
	BundleFingerprint   string    `json:"bundle_fingerprint"`
	BaselineFingerprint string    `json:"baseline_fingerprint"`
	DetectedAt          time.Time `json:"detected_at"`
	Findings            []Finding `json:"findings"`
	Stats               Stats     `json:"stats"`
}

// Config controls detector behaviour.
type Config struct {
	// BaselineEnvironment is the reference environment, defaults to "prod".
	BaselineEnvironment string
	// ExemptionAllowedEnvs lists the only environments where exemptions may exist.
	ExemptionAllowedEnvs map[string]bool
	// DefaultIgnoreKeys are volatile paths ignored in every bundle.
	DefaultIgnoreKeys []string
	// ExpiredExemptionIsDrift reports exemptions past their expiry time.
	ExpiredExemptionIsDrift bool
}

// Snapshot is the persisted state of one environment's last scan.
type Snapshot struct {
	Environment string    `json:"environment"`
	Revision    string    `json:"revision"`
	Fingerprint string    `json:"fingerprint"`
	ManifestSig string    `json:"manifest_sig"`
	TakenAt     time.Time `json:"taken_at"`
	// ContentChangedAt records when the current content first appeared, which
	// lets a safety-net scan attribute latency even when the event was lost.
	ContentChangedAt time.Time `json:"content_changed_at"`
	FindingIDs       []string  `json:"finding_ids"`
}
