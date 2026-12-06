package confidence

import (
	"testing"

	"github.com/Checkmarx/kics/v2/pkg/model"
	"github.com/stretchr/testify/require"
)

func fullEvidence() Evidence {
	return Evidence{
		SearchKey:        "aws_s3_bucket[b].acl",
		SearchValue:      "public-read",
		KeyExpectedValue: "'acl' is equal 'private'",
		KeyActualValue:   "'acl' is equal 'public-read'",
		IssueType:        model.IssueTypeIncorrectValue,
		Line:             12,
		SearchLine:       12,
		ResourceType:     "aws_s3_bucket",
		ResourceName:     "b",
		ResolvedFile:     "main.tf",
	}
}

func TestEvidenceFromVulnerabilityCarriesEveryField(t *testing.T) {
	item := model.Vulnerability{
		SearchKey:        "key",
		SearchValue:      "value",
		KeyExpectedValue: "expected",
		KeyActualValue:   "actual",
		IssueType:        model.IssueTypeMissingAttribute,
		Line:             4,
		SearchLine:       4,
		ResourceType:     "aws_s3_bucket",
		ResourceName:     "bucket",
		FileName:         "main.tf",
	}

	evidence := EvidenceFromVulnerability(item)

	require.Equal(t, "key", evidence.SearchKey)
	require.Equal(t, "value", evidence.SearchValue)
	require.Equal(t, "expected", evidence.KeyExpectedValue)
	require.Equal(t, "actual", evidence.KeyActualValue)
	require.Equal(t, model.IssueTypeMissingAttribute, evidence.IssueType)
	require.Equal(t, 4, evidence.Line)
	require.Equal(t, 4, evidence.SearchLine)
	require.Equal(t, "aws_s3_bucket", evidence.ResourceType)
	require.Equal(t, "bucket", evidence.ResourceName)
	require.Equal(t, "main.tf", evidence.ResolvedFile)
	require.False(t, evidence.IsEmpty())
}

func TestEvaluate_FullEvidenceIsHighConfidence(t *testing.T) {
	result := Evaluate(fullEvidence(), 1)

	require.False(t, result.Contradiction)
	require.Equal(t, model.ReachabilityReachable, result.Reachability)
	require.Equal(t, model.ConfidenceTierHigh, result.Tier)
	require.GreaterOrEqual(t, result.Score, thresholdHigh)
	require.LessOrEqual(t, result.Score, 100)
}

// Boundary 1: empty evidence must produce the lowest tier and never panic.
func TestEvaluate_EmptyEvidence(t *testing.T) {
	result := Evaluate(Evidence{}, 1)

	require.True(t, Evidence{}.IsEmpty())
	require.Equal(t, 0, result.Score)
	require.Equal(t, model.ConfidenceTierNone, result.Tier)
	require.Equal(t, 0, result.EvidenceCount)
	require.Equal(t, model.ReachabilityUnreachable, result.Reachability)
	require.False(t, result.Contradiction)
	require.True(t, IsLow(result.Tier))
}

func TestEvaluate_WhitespaceOnlyEvidenceIsTreatedAsEmpty(t *testing.T) {
	evidence := Evidence{SearchKey: "  ", KeyActualValue: "\n\t"}
	require.True(t, evidence.IsEmpty())
	require.Equal(t, model.ConfidenceTierNone, Evaluate(evidence, 1).Tier)
}

func TestEvaluate_EngineSentinelsAreNotCountedAsEvidence(t *testing.T) {
	// IncorrectValue and line 1 are engine defaults for missing evidence and
	// "n/a" marks an absent resource identity.
	evidence := Evidence{
		IssueType:    model.IssueTypeIncorrectValue,
		Line:         fallbackLine,
		ResourceType: undefinedValue,
		ResourceName: undefinedValue,
	}
	require.True(t, evidence.IsEmpty())
	result := Evaluate(evidence, 1)
	require.Equal(t, model.ConfidenceTierNone, result.Tier)
	require.Equal(t, 0, result.EvidenceCount)
	require.Equal(t, model.ReachabilityUnreachable, result.Reachability)
}

// Boundary 2: contradictory evidence (actual matches expected) is capped below
// High and carries the contradiction flag.
func TestEvaluate_ContradictoryEvidence(t *testing.T) {
	evidence := fullEvidence()
	evidence.KeyActualValue = "'acl' is equal 'private'"

	withoutContradiction := Evaluate(fullEvidence(), 1)
	withContradiction := Evaluate(evidence, 1)

	require.True(t, withContradiction.Contradiction)
	require.NotEqual(t, model.ConfidenceTierHigh, withContradiction.Tier)
	require.Less(t, withContradiction.Score, withoutContradiction.Score)
	require.LessOrEqual(t, withoutContradiction.Score-withContradiction.Score, contradictionPenalty)
	require.Greater(t, withoutContradiction.Score-withContradiction.Score, 0)
}

func TestEvaluate_ContradictionOnQuotedValuePhrasing(t *testing.T) {
	evidence := Evidence{
		KeyExpectedValue: "GuardDuty Detector 'enable' is equal 'true'",
		KeyActualValue:   "GuardDuty Detector 'enable' is equal 'true'",
		IssueType:        model.IssueTypeIncorrectValue,
	}
	require.True(t, evidence.HasContradiction())
}

func TestEvaluate_MissingAttributeIsNeverContradictory(t *testing.T) {
	evidence := Evidence{
		KeyExpectedValue: "encryption_options is defined",
		KeyActualValue:   "encryption_options is not defined",
		IssueType:        model.IssueTypeMissingAttribute,
	}
	require.False(t, evidence.HasContradiction())
}

// Boundary 3: equal confidence must be ordered deterministically and never
// produce an unstable ordering.
func TestSort_EqualConfidenceIsDeterministic(t *testing.T) {
	entries := []Entry{
		{QueryName: "z", FileName: "main.tf", Line: 3, Tier: model.ConfidenceTierMedium, Score: 60,
			Reachability: model.ReachabilityReachable, Severity: model.SeverityHigh},
		{QueryName: "a", FileName: "main.tf", Line: 3, Tier: model.ConfidenceTierMedium, Score: 60,
			Reachability: model.ReachabilityReachable, Severity: model.SeverityHigh},
		{QueryName: "a", FileName: "main.tf", Line: 1, Tier: model.ConfidenceTierMedium, Score: 60,
			Reachability: model.ReachabilityReachable, Severity: model.SeverityHigh},
	}

	Sort(entries)

	require.Equal(t, 1, entries[0].Line)
	require.Equal(t, "a", entries[0].QueryName)
	require.Equal(t, "a", entries[1].QueryName)
	require.Equal(t, 3, entries[1].Line)
	require.Equal(t, "z", entries[2].QueryName)

	// Sorting again keeps the order stable.
	Sort(entries)
	require.Equal(t, 1, entries[0].Line)
	require.Equal(t, "z", entries[2].QueryName)
}

func TestSort_StrongerTierAndScoreComeFirst(t *testing.T) {
	entries := []Entry{
		{QueryName: "low", Tier: model.ConfidenceTierLow, Score: 25},
		{QueryName: "high", Tier: model.ConfidenceTierHigh, Score: 90},
		{QueryName: "medium", Tier: model.ConfidenceTierMedium, Score: 60},
	}
	Sort(entries)
	require.Equal(t, "high", entries[0].QueryName)
	require.Equal(t, "medium", entries[1].QueryName)
	require.Equal(t, "low", entries[2].QueryName)
}

func TestSort_ContradictionBreaksScoreTieTowardsTheEnd(t *testing.T) {
	entries := []Entry{
		{QueryName: "contradicted", Tier: model.ConfidenceTierMedium, Score: 55, Contradiction: true},
		{QueryName: "clean", Tier: model.ConfidenceTierMedium, Score: 55, Contradiction: false},
	}
	Sort(entries)
	require.Equal(t, "clean", entries[0].QueryName)
}

// Boundary 4: several results on the same resource dilute confidence and are
// reported with the repeat count.
func TestEvaluate_SameResourceMultipleResults(t *testing.T) {
	evidence := fullEvidence()

	single := Evaluate(evidence, 1)
	repeated := Evaluate(evidence, 4)

	require.Equal(t, 1, single.ResourceRepeats)
	require.Equal(t, 4, repeated.ResourceRepeats)
	require.Less(t, repeated.Score, single.Score)
	// Dilution never removes more than half of the score.
	require.GreaterOrEqual(t, repeated.Score, single.Score/2)
}

func TestEvaluate_ReachabilityLevels(t *testing.T) {
	partial := Evidence{ResolvedFile: "main.tf"}
	require.Equal(t, reachabilityPartial, partial.reachability())
	require.Equal(t, model.ReachabilityPartial, Evaluate(partial, 1).Reachability)

	reachable := Evidence{ResolvedFile: "main.tf", Line: 5}
	require.Equal(t, model.ReachabilityReachable, Evaluate(reachable, 1).Reachability)

	require.Equal(t, model.ReachabilityUnreachable, Evaluate(Evidence{}, 1).Reachability)
}

func TestTierFor_ThresholdsAndContradictionCap(t *testing.T) {
	require.Equal(t, model.ConfidenceTierHigh, TierFor(100, false))
	require.Equal(t, model.ConfidenceTierHigh, TierFor(thresholdHigh, false))
	require.Equal(t, model.ConfidenceTierMedium, TierFor(thresholdHigh, true))
	require.Equal(t, model.ConfidenceTierMedium, TierFor(thresholdMedium, false))
	require.Equal(t, model.ConfidenceTierLow, TierFor(thresholdLow, false))
	require.Equal(t, model.ConfidenceTierNone, TierFor(thresholdLow-1, false))
	require.Equal(t, model.ConfidenceTierNone, TierFor(-5, false))
}

func TestEvaluate_ResourceRepeatsBelowOneIsNormalized(t *testing.T) {
	require.Equal(t, 1, Evaluate(fullEvidence(), 0).ResourceRepeats)
	require.Equal(t, 1, Evaluate(fullEvidence(), -3).ResourceRepeats)
}
