package confidence

import (
	"sort"

	"github.com/Checkmarx/kics/v2/pkg/model"
)

// Apply evaluates every result of the summary, annotates queries and files with
// confidence score/tier, builds the "query - evidence - confidence - tier"
// table, sorts the output and fills the low confidence isolation bucket. It must
// run before any report is rendered.
func Apply(summary *model.Summary) {
	if summary == nil {
		return
	}

	repeats := countResourceRepeats(summary)

	table := Table{
		Entries:      make([]Entry, 0, countResults(summary)),
		TierCounters: emptyTierCounters(),
	}

	annotateQueries(summary.Queries, repeats, &table)
	annotateQueries(summary.Bom, repeats, &table)

	Sort(table.Entries)

	sort.SliceStable(summary.Queries, func(i, j int) bool {
		return queryLess(summary.Queries[i], summary.Queries[j])
	})
	sort.SliceStable(summary.Bom, func(i, j int) bool {
		return queryLess(summary.Bom[i], summary.Bom[j])
	})

	summary.ConfidenceTable = model.ConfidenceTable{
		Entries:      toModelEntries(table.Entries),
		TierCounters: toModelCounters(table.TierCounters),
	}
	summary.ConfidenceCounters = model.ConfidenceCounters{
		High:   table.TierCounters[model.ConfidenceTierHigh],
		Medium: table.TierCounters[model.ConfidenceTierMedium],
		Low:    table.TierCounters[model.ConfidenceTierLow],
		None:   table.TierCounters[model.ConfidenceTierNone],
		LowConfidence: table.TierCounters[model.ConfidenceTierLow] +
			table.TierCounters[model.ConfidenceTierNone],
	}

	summary.LowConfidenceQueries = isolateLowConfidence(summary.Queries)
}

// queryLess orders grouped queries: strongest confidence tier first, then the
// highest confidence score, then severity and finally the query name so equal
// confidence remains deterministic.
func queryLess(a, b model.QueryResult) bool {
	if a.ConfidenceTier != b.ConfidenceTier {
		return tierRank(a.ConfidenceTier) < tierRank(b.ConfidenceTier)
	}
	if a.ConfidenceScore != b.ConfidenceScore {
		return a.ConfidenceScore > b.ConfidenceScore
	}
	if a.Severity != b.Severity {
		return severityRank(a.Severity) < severityRank(b.Severity)
	}
	return a.QueryName < b.QueryName
}

func annotateQueries(queries model.QueryResultSlice, repeats map[string]int, table *Table) {
	for i := range queries {
		query := &queries[i]
		strongestTier := model.ConfidenceTierNone
		bestScore := 0

		for j := range query.Files {
			tier, score := annotateFile(query, &query.Files[j], repeats, table)
			if tierRank(tier) < tierRank(strongestTier) {
				strongestTier = tier
				bestScore = score
			} else if tier == strongestTier && score > bestScore {
				bestScore = score
			}
		}

		sort.SliceStable(query.Files, func(a, b int) bool {
			return fileLess(query.Files[a], query.Files[b])
		})

		query.ConfidenceTier = strongestTier
		query.ConfidenceScore = bestScore
	}
}

func annotateFile(query *model.QueryResult, file *model.VulnerableFile,
	repeats map[string]int, table *Table) (model.ConfidenceTier, int) {
	evidence := EvidenceFromFile(*query, *file)
	key := resourceKey(file.FileName, file.ResourceType, file.ResourceName)
	result := Evaluate(evidence, repeats[key])

	tier := result.Tier
	if query.Severity == model.SeverityTrace {
		tier = capTier(tier, model.ConfidenceTierMedium)
	}

	file.ConfidenceScore = result.Score
	file.ConfidenceTier = tier
	file.ConfidenceReach = result.Reachability
	file.EvidenceCount = result.EvidenceCount
	file.Contradiction = result.Contradiction
	file.ResourceRepeats = result.ResourceRepeats

	table.Entries = append(table.Entries, Entry{
		QueryID:         query.QueryID,
		QueryName:       query.QueryName,
		Severity:        query.Severity,
		FileName:        file.FileName,
		Line:            file.Line,
		ResourceType:    file.ResourceType,
		ResourceName:    file.ResourceName,
		SimilarityID:    file.SimilarityID,
		Evidence:        evidence,
		Score:           result.Score,
		Tier:            tier,
		EvidenceCount:   result.EvidenceCount,
		Contradiction:   result.Contradiction,
		Reachability:    result.Reachability,
		ResourceRepeats: result.ResourceRepeats,
	})
	table.TierCounters[tier]++

	return tier, result.Score
}

// isolateLowConfidence builds a copy of the queries containing only the
// isolated (LOW/NONE) results so the main output stays focused while no finding
// is dropped.
func isolateLowConfidence(queries model.QueryResultSlice) model.QueryResultSlice {
	isolated := make(model.QueryResultSlice, 0)
	for i := range queries {
		lowFiles := make([]model.VulnerableFile, 0)
		for j := range queries[i].Files {
			if IsLow(queries[i].Files[j].ConfidenceTier) {
				lowFiles = append(lowFiles, queries[i].Files[j])
			}
		}
		if len(lowFiles) == 0 {
			continue
		}
		queryCopy := queries[i]
		queryCopy.Files = lowFiles
		queryCopy.ConfidenceTier = model.ConfidenceTierNone
		queryCopy.ConfidenceScore = 0
		for j := range lowFiles {
			if tierRank(lowFiles[j].ConfidenceTier) < tierRank(queryCopy.ConfidenceTier) {
				queryCopy.ConfidenceTier = lowFiles[j].ConfidenceTier
				queryCopy.ConfidenceScore = lowFiles[j].ConfidenceScore
			}
		}
		isolated = append(isolated, queryCopy)
	}
	sort.SliceStable(isolated, func(i, j int) bool {
		if tierRank(isolated[i].ConfidenceTier) != tierRank(isolated[j].ConfidenceTier) {
			return tierRank(isolated[i].ConfidenceTier) < tierRank(isolated[j].ConfidenceTier)
		}
		return isolated[i].QueryName < isolated[j].QueryName
	})
	return isolated
}

func fileLess(a, b model.VulnerableFile) bool {
	if a.ConfidenceTier != b.ConfidenceTier {
		return tierRank(a.ConfidenceTier) < tierRank(b.ConfidenceTier)
	}
	if a.ConfidenceScore != b.ConfidenceScore {
		return a.ConfidenceScore > b.ConfidenceScore
	}
	if a.Contradiction != b.Contradiction {
		return !a.Contradiction
	}
	if a.EvidenceCount != b.EvidenceCount {
		return a.EvidenceCount > b.EvidenceCount
	}
	if a.FileName != b.FileName {
		return a.FileName < b.FileName
	}
	return a.Line < b.Line
}

func countResults(summary *model.Summary) int {
	total := 0
	for i := range summary.Queries {
		total += len(summary.Queries[i].Files)
	}
	for i := range summary.Bom {
		total += len(summary.Bom[i].Files)
	}
	return total
}

func toModelEntries(entries []Entry) []model.ConfidenceEntry {
	rows := make([]model.ConfidenceEntry, 0, len(entries))
	for i := range entries {
		entry := entries[i]
		rows = append(rows, model.ConfidenceEntry{
			QueryID:         entry.QueryID,
			QueryName:       entry.QueryName,
			Severity:        entry.Severity,
			FileName:        entry.FileName,
			Line:            entry.Line,
			ResourceType:    entry.ResourceType,
			ResourceName:    entry.ResourceName,
			SimilarityID:    entry.SimilarityID,
			EvidenceCount:   entry.EvidenceCount,
			Contradiction:   entry.Contradiction,
			Reachability:    entry.Reachability,
			ResourceRepeats: entry.ResourceRepeats,
			ConfidenceScore: entry.Score,
			ConfidenceTier:  entry.Tier,
		})
	}
	return rows
}

func toModelCounters(counters map[model.ConfidenceTier]int) map[model.ConfidenceTier]int {
	return map[model.ConfidenceTier]int{
		model.ConfidenceTierHigh:   counters[model.ConfidenceTierHigh],
		model.ConfidenceTierMedium: counters[model.ConfidenceTierMedium],
		model.ConfidenceTierLow:    counters[model.ConfidenceTierLow],
		model.ConfidenceTierNone:   counters[model.ConfidenceTierNone],
	}
}
