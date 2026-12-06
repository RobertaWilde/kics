package confidence

import (
	"testing"
	"time"

	"github.com/Checkmarx/kics/v2/pkg/model"
	"github.com/stretchr/testify/require"
)

func file(name string, line int, evidence model.VulnerableFile) model.VulnerableFile {
	evidence.FileName = name
	evidence.Line = line
	if evidence.VulnLines == nil {
		evidence.VulnLines = &[]model.CodeLine{}
	}
	return evidence
}

func strongFile(name string, line int) model.VulnerableFile {
	return file(name, line, model.VulnerableFile{
		IssueType:        model.IssueTypeIncorrectValue,
		SearchKey:        "aws_s3_bucket[b].acl",
		SearchLine:       line,
		SearchValue:      "public-read",
		KeyExpectedValue: "'acl' is equal 'private'",
		KeyActualValue:   "'acl' is equal 'public-read'",
		ResourceType:     "aws_s3_bucket",
		ResourceName:     "b",
	})
}

func weakFile(name string, line int) model.VulnerableFile {
	return file(name, line, model.VulnerableFile{
		ResourceType: "aws_s3_bucket",
		ResourceName: "w",
	})
}

func testSummary() *model.Summary {
	return &model.Summary{
		Queries: model.QueryResultSlice{
			{
				QueryID:   "q-strong",
				QueryName: "Strong Query",
				Severity:  model.SeverityHigh,
				Files: []model.VulnerableFile{
					strongFile("main.tf", 12),
					weakFile("main.tf", 30),
				},
			},
			{
				QueryID:   "q-weak",
				QueryName: "Weak Query",
				Severity:  model.SeverityMedium,
				Files: []model.VulnerableFile{
					weakFile("other.tf", 7),
				},
			},
		},
		Bom: model.QueryResultSlice{},
	}
}

func TestApply_AnnotatesScoresTiersAndTable(t *testing.T) {
	summary := testSummary()

	Apply(summary)

	require.Len(t, summary.ConfidenceTable.Entries, 3)
	require.Equal(t, 3, summary.ConfidenceCounters.High+summary.ConfidenceCounters.Medium+
		summary.ConfidenceCounters.Low+summary.ConfidenceCounters.None)

	strong := summary.Queries[0].Files[0]
	require.Equal(t, model.ConfidenceTierHigh, strong.ConfidenceTier)
	require.Greater(t, strong.ConfidenceScore, 0)
	require.Equal(t, model.ReachabilityReachable, strong.ConfidenceReach)
	require.Greater(t, strong.EvidenceCount, 0)

	weak := summary.Queries[0].Files[1]
	require.True(t, IsLow(weak.ConfidenceTier))
	require.Equal(t, model.ConfidenceTierLow, weak.ConfidenceTier)

	// Query tier is the strongest of its files.
	require.Equal(t, model.ConfidenceTierHigh, summary.Queries[0].ConfidenceTier)
	require.Equal(t, model.ConfidenceTierLow, summary.Queries[1].ConfidenceTier)
}

func TestApply_TableIsSortedBeforeOutput(t *testing.T) {
	summary := testSummary()
	Apply(summary)

	entries := summary.ConfidenceTable.Entries
	for i := 1; i < len(entries); i++ {
		require.LessOrEqual(t, tierRank(entries[i-1].ConfidenceTier), tierRank(entries[i].ConfidenceTier))
	}
	require.Equal(t, model.ConfidenceTierHigh, entries[0].ConfidenceTier)
}

func TestApply_QueriesAreSortedByConfidenceFirst(t *testing.T) {
	summary := testSummary()
	Apply(summary)

	require.Equal(t, "q-strong", summary.Queries[0].QueryID)
	require.Equal(t, "q-weak", summary.Queries[1].QueryID)
}

func TestApply_LowConfidenceIsolationBucket(t *testing.T) {
	summary := testSummary()
	Apply(summary)

	require.NotEmpty(t, summary.LowConfidenceQueries)

	totalIsolatedFiles := 0
	for i := range summary.LowConfidenceQueries {
		for j := range summary.LowConfidenceQueries[i].Files {
			require.True(t, IsLow(summary.LowConfidenceQueries[i].Files[j].ConfidenceTier))
			totalIsolatedFiles++
		}
	}
	// weakFile appears twice: once per query.
	require.Equal(t, 2, totalIsolatedFiles)
	require.Equal(t, 2, summary.ConfidenceCounters.LowConfidence)

	// Nothing is dropped from the main queries slice.
	require.Len(t, summary.Queries[0].Files, 2)
}

func TestApply_EmptySummaryDoesNotPanic(t *testing.T) {
	summary := &model.Summary{
		Queries: model.QueryResultSlice{},
		Bom:     model.QueryResultSlice{},
	}
	Apply(summary)

	require.Empty(t, summary.ConfidenceTable.Entries)
	require.Empty(t, summary.LowConfidenceQueries)
	require.Equal(t, 0, summary.ConfidenceCounters.LowConfidence)
}

func TestApply_NilSummaryDoesNotPanic(t *testing.T) {
	Apply(nil)
}

func TestApply_SameResourceMultipleResultsAreCounted(t *testing.T) {
	summary := &model.Summary{
		Queries: model.QueryResultSlice{
			{
				QueryID: "q", Severity: model.SeverityHigh,
				Files: []model.VulnerableFile{
					strongFile("main.tf", 1),
					strongFile("main.tf", 2),
					strongFile("main.tf", 3),
				},
			},
		},
	}

	Apply(summary)

	for i := range summary.ConfidenceTable.Entries {
		require.Equal(t, 3, summary.ConfidenceTable.Entries[i].ResourceRepeats)
	}
}

func TestApply_BillOfMaterialsIsCappedAtMedium(t *testing.T) {
	summary := &model.Summary{
		Queries: model.QueryResultSlice{},
		Bom: model.QueryResultSlice{
			{
				QueryID: "bom", Severity: model.SeverityTrace,
				Files: []model.VulnerableFile{strongFile("main.tf", 1)},
			},
		},
	}

	Apply(summary)

	require.Equal(t, model.ConfidenceTierMedium, summary.ConfidenceTable.Entries[0].ConfidenceTier)
}

// Performance gate: computing confidence for 100k results must stay under 1s.
func BenchmarkApply100kResults(b *testing.B) {
	const resultCount = 100000
	files := make([]model.VulnerableFile, 0, resultCount)
	for i := 0; i < resultCount; i++ {
		if i%10 == 0 {
			files = append(files, weakFile("main.tf", i))
		} else {
			files = append(files, strongFile("main.tf", i))
		}
	}
	summary := &model.Summary{
		Queries: model.QueryResultSlice{{QueryID: "q", Severity: model.SeverityHigh, Files: files}},
	}

	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		Apply(summary)
	}
}

func TestApply100kResultsUnderOneSecond(t *testing.T) {
	if testing.Short() {
		t.Skip("performance gate skipped in short mode")
	}
	const resultCount = 100000
	files := make([]model.VulnerableFile, 0, resultCount)
	for i := 0; i < resultCount; i++ {
		if i%10 == 0 {
			files = append(files, weakFile("main.tf", i))
		} else {
			files = append(files, strongFile("main.tf", i))
		}
	}
	summary := &model.Summary{
		Queries: model.QueryResultSlice{{QueryID: "q", Severity: model.SeverityHigh, Files: files}},
	}

	// Warm up allocators and the sort path so the measurement reflects steady
	// state confidence computation rather than first-run growth.
	Apply(summary)

	start := time.Now()
	Apply(summary)
	elapsed := time.Since(start)

	require.Len(t, summary.ConfidenceTable.Entries, resultCount)
	require.Equal(t, resultCount, summary.ConfidenceCounters.High+summary.ConfidenceCounters.Medium+
		summary.ConfidenceCounters.Low+summary.ConfidenceCounters.None)
	require.Less(t, elapsed, time.Second,
		"confidence computation for %d results must stay under 1s, took %s", resultCount, elapsed)
}
