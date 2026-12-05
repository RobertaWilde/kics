package baseline

import "time"

// PruneReason explains why a suppression was removed during cleanup.
type PruneReason string

const (
	// PruneExpired marks suppressions whose ExpiresAt has passed.
	PruneExpired PruneReason = "expired"
	// PruneUnknownRule marks suppressions whose queryID refers to a rule
	// that no longer exists in the current query catalog.
	PruneUnknownRule PruneReason = "unknown-rule"
)

// PrunedEntry is a removed suppression together with the reason.
type PrunedEntry struct {
	Suppression Suppression
	Reason      PruneReason
}

// Prune removes stale suppressions from the baseline in place and returns
// what was removed:
//
//   - expired suppressions (ExpiresAt at or before now);
//   - suppressions pointing at rules that no longer exist, when knownRules
//     is non-nil. Suppressions identified only by similarityID are kept,
//     since they cannot be attributed to a rule.
//
// Inherited rows (InheritedFrom != "") are owned by their source baseline
// and are never pruned here; clean them up in the project that defines them.
// Pass the zero Time to use time.Now().
func (b *Baseline) Prune(now time.Time, knownRules map[string]struct{}) []PrunedEntry {
	if now.IsZero() {
		now = time.Now()
	}
	kept := b.Suppressions[:0]
	var removed []PrunedEntry
	for _, s := range b.Suppressions {
		if s.InheritedFrom != "" {
			kept = append(kept, s)
			continue
		}
		switch {
		case s.Expired(now):
			removed = append(removed, PrunedEntry{Suppression: s, Reason: PruneExpired})
		case knownRules != nil && s.QueryID != "" && !ruleKnown(knownRules, s.QueryID):
			removed = append(removed, PrunedEntry{Suppression: s, Reason: PruneUnknownRule})
		default:
			kept = append(kept, s)
		}
	}
	// Drop the tail so removed entries are not aliased by the backing array.
	for i := len(kept); i < len(b.Suppressions); i++ {
		b.Suppressions[i] = Suppression{}
	}
	b.Suppressions = kept
	return removed
}

func ruleKnown(knownRules map[string]struct{}, queryID string) bool {
	_, ok := knownRules[queryID]
	return ok
}
