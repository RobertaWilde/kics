package confidence

import (
	"sort"
	"strings"

	"github.com/Checkmarx/kics/v2/pkg/model"
)

// Entry is one row of the "query - evidence - confidence - tier" table.
// A row is produced for every individual result before any report is rendered,
// which guarantees tiering happens before output.
type Entry struct {
	QueryID         string
	QueryName       string
	Severity        model.Severity
	FileName        string
	Line            int
	ResourceType    string
	ResourceName    string
	SimilarityID    string
	Evidence        Evidence
	Score           int
	Tier            model.ConfidenceTier
	EvidenceCount   int
	Contradiction   bool
	Reachability    model.ConfidenceReachability
	ResourceRepeats int
}

// Table is the ordered collection of confidence rows plus the tier counters
// used by the reports and the console summary.
type Table struct {
	Entries      []Entry
	TierCounters map[model.ConfidenceTier]int
}

// Sort orders rows from the most to the least trustworthy. Ties are broken
// deterministically so equal scores never produce unstable output:
// tier, score, contradiction-free, evidence count, reachability, severity,
// query name, file name and finally line. The boundary case "equal confidence"
// is therefore fully ordered.
func Sort(entries []Entry) {
	sort.SliceStable(entries, func(i, j int) bool {
		return less(entries[i], entries[j])
	})
}

func less(a, b Entry) bool {
	if a.Tier != b.Tier {
		return tierRank(a.Tier) < tierRank(b.Tier)
	}
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	if a.Contradiction != b.Contradiction {
		return !a.Contradiction
	}
	if a.EvidenceCount != b.EvidenceCount {
		return a.EvidenceCount > b.EvidenceCount
	}
	if a.Reachability != b.Reachability {
		return reachabilityRank(a.Reachability) < reachabilityRank(b.Reachability)
	}
	if a.Severity != b.Severity {
		return severityRank(a.Severity) < severityRank(b.Severity)
	}
	if a.QueryName != b.QueryName {
		return a.QueryName < b.QueryName
	}
	if a.FileName != b.FileName {
		return a.FileName < b.FileName
	}
	if a.ResourceName != b.ResourceName {
		return a.ResourceName < b.ResourceName
	}
	return a.Line < b.Line
}

// QueryTier returns the strongest tier observed among the entries of a query.
// It is used to annotate and sort grouped query output.
func (t Table) QueryTier(queryID string) model.ConfidenceTier {
	strongest := model.ConfidenceTierNone
	for i := range t.Entries {
		if t.Entries[i].QueryID == queryID && tierRank(t.Entries[i].Tier) < tierRank(strongest) {
			strongest = t.Entries[i].Tier
		}
	}
	return strongest
}

// EntryFor returns the confidence row of a specific result, identified by query
// id, file and line. The boolean is false when the result is unknown.
func (t Table) EntryFor(queryID, fileName string, line int) (Entry, bool) {
	for i := range t.Entries {
		entry := t.Entries[i]
		if entry.QueryID == queryID && entry.FileName == fileName && entry.Line == line {
			return entry, true
		}
	}
	return Entry{}, false
}

// countResourceRepeats counts how many results hit the same resource. The key is
// scoped by file so resources in different files never collide.
func countResourceRepeats(summary *model.Summary) map[string]int {
	repeats := make(map[string]int)
	count := func(queries model.QueryResultSlice) {
		for i := range queries {
			for j := range queries[i].Files {
				file := queries[i].Files[j]
				repeats[resourceKey(file.FileName, file.ResourceType, file.ResourceName)]++
			}
		}
	}
	count(summary.Queries)
	count(summary.Bom)
	return repeats
}

func resourceKey(fileName, resourceType, resourceName string) string {
	return strings.Join([]string{fileName, resourceType, resourceName}, "\x00")
}

func emptyTierCounters() map[model.ConfidenceTier]int {
	return map[model.ConfidenceTier]int{
		model.ConfidenceTierHigh:   0,
		model.ConfidenceTierMedium: 0,
		model.ConfidenceTierLow:    0,
		model.ConfidenceTierNone:   0,
	}
}

func tierRank(tier model.ConfidenceTier) int {
	switch tier {
	case model.ConfidenceTierHigh:
		return 0
	case model.ConfidenceTierMedium:
		return 1
	case model.ConfidenceTierLow:
		return 2
	default:
		return 3
	}
}

func reachabilityRank(reachability model.ConfidenceReachability) int {
	switch reachability {
	case model.ReachabilityReachable:
		return 0
	case model.ReachabilityPartial:
		return 1
	default:
		return 2
	}
}

func severityRank(severity model.Severity) int {
	switch severity {
	case model.SeverityCritical:
		return 0
	case model.SeverityHigh:
		return 1
	case model.SeverityMedium:
		return 2
	case model.SeverityLow:
		return 3
	case model.SeverityInfo:
		return 4
	default:
		return 5
	}
}

func capTier(tier, cap model.ConfidenceTier) model.ConfidenceTier {
	if tierRank(tier) < tierRank(cap) {
		return cap
	}
	return tier
}
