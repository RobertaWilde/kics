package printer

import (
	"strings"
	"testing"

	"github.com/Checkmarx/kics/v2/pkg/confidence"
	"github.com/Checkmarx/kics/v2/pkg/model"
	"github.com/Checkmarx/kics/v2/test"
	"github.com/stretchr/testify/require"
)

func TestPrintResult_WithConfidenceIsolation(t *testing.T) {
	summary := cloneSummary(test.ComplexSummaryMock)
	confidence.Apply(&summary)

	printer := NewPrinter(true)

	output, err := test.CaptureOutput(func() error {
		return PrintResult(&summary, printer, false)
	})
	require.NoError(t, err)

	require.Contains(t, output, "Confidence Summary:")
	require.Contains(t, output, "ISOLATED (LOW+NONE):")

	if summary.ConfidenceCounters.LowConfidence > 0 {
		require.Contains(t, output, "Low Confidence Results (isolated)")
		require.Contains(t, output, "Isolated Results:")
	}

	require.Contains(t, output, "Query-Evidence-Confidence-Tier Table")
	require.Contains(t, output, "MEDIUM")

	// Main section must never render isolated files.
	lines := strings.Split(output, "\n")
	inLowSection := false
	for _, line := range lines {
		if strings.Contains(line, "Low Confidence Results (isolated)") {
			inLowSection = true
		}
		if !inLowSection {
			require.NotContains(t, line, "Isolated Results:")
		}
	}
}

func TestPrintResult_WithoutConfidenceKeepsLegacyOutput(t *testing.T) {
	summary := cloneSummary(test.ComplexSummaryMock)
	printer := NewPrinter(true)

	output, err := test.CaptureOutput(func() error {
		return PrintResult(&summary, printer, false)
	})
	require.NoError(t, err)

	require.NotContains(t, output, "Confidence Summary:")
	require.NotContains(t, output, "Low Confidence Results (isolated)")
	require.NotContains(t, output, "Query-Evidence-Confidence-Tier Table")
}

func TestPrintResult_LowConfidenceFileIsIsolatedFromMainSection(t *testing.T) {
	summary := model.Summary{
		Queries: model.QueryResultSlice{
			{
				QueryID:   "q-mixed",
				QueryName: "Mixed Evidence Query",
				Severity:  model.SeverityHigh,
				Files: []model.VulnerableFile{
					{
						FileName:         "strong.tf",
						Line:             3,
						IssueType:        model.IssueTypeIncorrectValue,
						SearchKey:        "resource.bucket.acl",
						SearchLine:       3,
						KeyExpectedValue: "'acl' is equal 'private'",
						KeyActualValue:   "'acl' is equal 'public'",
						VulnLines:        &[]model.CodeLine{},
					},
					{
						// only a resource identity is known: weak evidence
						FileName:     "weak.tf",
						Line:         9,
						ResourceType: "aws_s3_bucket",
						ResourceName: "shadow",
						VulnLines:    &[]model.CodeLine{},
					},
				},
			},
		},
	}
	confidence.Apply(&summary)

	require.Equal(t, model.ConfidenceTierHigh, summary.Queries[0].Files[0].ConfidenceTier)
	require.True(t, confidence.IsLow(summary.Queries[0].Files[1].ConfidenceTier))

	printer := NewPrinter(true)
	output, err := test.CaptureOutput(func() error {
		return PrintResult(&summary, printer, false)
	})
	require.NoError(t, err)

	mainSection := strings.Split(output, "Low Confidence Results (isolated)")[0]
	require.Contains(t, mainSection, "strong.tf:3")
	require.NotContains(t, mainSection, "weak.tf:9")
	require.Contains(t, output, "Low Confidence Results (isolated)")
	require.Contains(t, output, "weak.tf:9")
	require.Contains(t, output, "ISOLATED (LOW+NONE): 1")
}

// cloneSummary duplicates slices so confidence.Apply cannot reorder the global
// test mocks shared with the legacy printer tests.
func cloneSummary(source model.Summary) model.Summary {
	clone := source
	clone.Queries = cloneQueries(source.Queries)
	clone.Bom = cloneQueries(source.Bom)
	return clone
}

func cloneQueries(queries model.QueryResultSlice) model.QueryResultSlice {
	clone := make(model.QueryResultSlice, len(queries))
	for i := range queries {
		clone[i] = queries[i]
		files := make([]model.VulnerableFile, len(queries[i].Files))
		copy(files, queries[i].Files)
		clone[i].Files = files
	}
	return clone
}
