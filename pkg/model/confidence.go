package model

// ConfidenceTier is the ordered confidence layer of a result. Lower rank means
// stronger evidence: High > Medium > Low > None.
type ConfidenceTier string

const (
	ConfidenceTierHigh   ConfidenceTier = "HIGH"
	ConfidenceTierMedium ConfidenceTier = "MEDIUM"
	ConfidenceTierLow    ConfidenceTier = "LOW"
	ConfidenceTierNone   ConfidenceTier = "NONE"
)

// ConfidenceReachability describes how reachable the flagged path is.
type ConfidenceReachability string

const (
	ReachabilityReachable   ConfidenceReachability = "REACHABLE"
	ReachabilityPartial     ConfidenceReachability = "PARTIAL"
	ReachabilityUnreachable ConfidenceReachability = "UNREACHABLE"
)

// AllConfidenceTiers lists every tier in strength order.
var AllConfidenceTiers = []ConfidenceTier{
	ConfidenceTierHigh,
	ConfidenceTierMedium,
	ConfidenceTierLow,
	ConfidenceTierNone,
}

// ConfidenceEntry is one row of the "query - evidence - confidence - tier"
// table, rendered before the report outputs are produced.
type ConfidenceEntry struct {
	QueryID         string                 `json:"query_id"`
	QueryName       string                 `json:"query_name"`
	Severity        Severity               `json:"severity"`
	FileName        string                 `json:"file_name"`
	Line            int                    `json:"line"`
	ResourceType    string                 `json:"resource_type,omitempty"`
	ResourceName    string                 `json:"resource_name,omitempty"`
	SimilarityID    string                 `json:"similarity_id,omitempty"`
	EvidenceCount   int                    `json:"evidence_count"`
	Contradiction   bool                   `json:"contradiction"`
	Reachability    ConfidenceReachability `json:"reachability"`
	ResourceRepeats int                    `json:"resource_repeats"`
	ConfidenceScore int                    `json:"confidence_score"`
	ConfidenceTier  ConfidenceTier         `json:"confidence_tier"`
}

// ConfidenceTable is the serialized form of the confidence table carried by a
// scan summary.
type ConfidenceTable struct {
	Entries      []ConfidenceEntry      `json:"entries"`
	TierCounters map[ConfidenceTier]int `json:"tier_counters"`
}

// ConfidenceCounters keeps the number of results per tier, including the
// isolated low confidence bucket.
type ConfidenceCounters struct {
	High          int `json:"high"`
	Medium        int `json:"medium"`
	Low           int `json:"low"`
	None          int `json:"none"`
	LowConfidence int `json:"low_confidence_isolated"`
}
