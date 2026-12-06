// Package confidence assigns every scan result a deterministic confidence score
// (0-100) based on the strength of the evidence produced by the query and on the
// reachability of the path where the evidence was found. Results are then mapped
// to ordered confidence tiers so operators can triage them and low confidence
// findings can be isolated from the main output.
package confidence

import (
	"strings"

	"github.com/Checkmarx/kics/v2/pkg/model"
)

// Score weights, grouped by evidence strength. The sum of all weights is 100 so
// the raw score is already expressed on a 0-100 scale and needs no allocation
// heavier than a few integer comparisons per result.
const (
	weightSearchKey     = 20
	weightActualValue   = 25
	weightExpectedValue = 15
	weightSearchValue   = 15
	weightLineLocated   = 15
	weightIssueType     = 10

	maxScore = 100
	minScore = 0
)

// Penalty applied to every result once contradictory evidence has been detected.
// Contradictions cap the tier below High even when other evidence is complete.
const contradictionPenalty = 35

// Sentinel values emitted by the engine when a query does not provide the
// underlying evidence. They must not be counted as real evidence, otherwise an
// evidence-less result would be wrongly promoted out of the low tier.
const (
	defaultIssueType = model.IssueTypeIncorrectValue
	fallbackLine     = 1
	undefinedValue   = "n/a"
)

// Tier thresholds, evaluated from the strongest tier downwards.
const (
	thresholdHigh   = 80
	thresholdMedium = 50
	thresholdLow    = 20
)

// Evidence holds the raw evidence produced by a query for a single result.
// Every field is optional: an empty Evidence is a valid (lowest confidence) input.
type Evidence struct {
	SearchKey        string
	SearchValue      string
	KeyExpectedValue string
	KeyActualValue   string
	IssueType        model.IssueType
	Line             int
	SearchLine       int
	ResourceType     string
	ResourceName     string
	ResolvedFile     string
}

// EvidenceFromVulnerability extracts the evidence carried by a detected result.
func EvidenceFromVulnerability(item model.Vulnerability) Evidence {
	return Evidence{
		SearchKey:        item.SearchKey,
		SearchValue:      item.SearchValue,
		KeyExpectedValue: item.KeyExpectedValue,
		KeyActualValue:   item.KeyActualValue,
		IssueType:        item.IssueType,
		Line:             item.Line,
		SearchLine:       item.SearchLine,
		ResourceType:     item.ResourceType,
		ResourceName:     item.ResourceName,
		ResolvedFile:     item.FileName,
	}
}

// EvidenceFromFile extracts the evidence carried by a result already grouped in a
// report query.
func EvidenceFromFile(query model.QueryResult, file model.VulnerableFile) Evidence {
	return Evidence{
		SearchKey:        file.SearchKey,
		SearchValue:      file.SearchValue,
		KeyExpectedValue: file.KeyExpectedValue,
		KeyActualValue:   file.KeyActualValue,
		IssueType:        file.IssueType,
		Line:             file.Line,
		SearchLine:       file.SearchLine,
		ResourceType:     file.ResourceType,
		ResourceName:     file.ResourceName,
		ResolvedFile:     file.FileName,
	}
}

// IsEmpty reports whether the result carries no usable evidence at all. Empty
// evidence is the first boundary case handled by the scorer.
func (e Evidence) IsEmpty() bool {
	return strings.TrimSpace(e.SearchKey) == "" &&
		strings.TrimSpace(e.SearchValue) == "" &&
		strings.TrimSpace(e.KeyExpectedValue) == "" &&
		strings.TrimSpace(e.KeyActualValue) == "" &&
		!e.hasIssueType() &&
		!e.hasLocatedLine() &&
		!meaningfulName(e.ResourceType) &&
		!meaningfulName(e.ResourceName)
}

func (e Evidence) hasIssueType() bool {
	issueType := strings.TrimSpace(string(e.IssueType))
	return issueType != "" && e.IssueType != defaultIssueType
}

func (e Evidence) hasLocatedLine() bool {
	// A search line of 1 without a search key is the engine fallback when line
	// detection fails, not a located evidence path.
	if e.SearchLine > fallbackLine {
		return true
	}
	return e.Line > fallbackLine
}

func meaningfulName(value string) bool {
	trimmed := strings.TrimSpace(value)
	return trimmed != "" && !strings.EqualFold(trimmed, undefinedValue)
}

// evidenceCount returns how many evidence signals are present. It powers both the
// evidence column of the confidence table and the "same resource, multiple
// results" boundary handling.
func (e Evidence) evidenceCount() int {
	count := 0
	if strings.TrimSpace(e.SearchKey) != "" {
		count++
	}
	if strings.TrimSpace(e.SearchValue) != "" {
		count++
	}
	if strings.TrimSpace(e.KeyExpectedValue) != "" {
		count++
	}
	if strings.TrimSpace(e.KeyActualValue) != "" {
		count++
	}
	if e.hasIssueType() {
		count++
	}
	if e.hasLocatedLine() {
		count++
	}
	if meaningfulName(e.ResourceType) || meaningfulName(e.ResourceName) {
		count++
	}
	return count
}

// HasContradiction detects evidence that fights itself:
//   - expected and actual values are both present but identical (the actual
//     state matches the expected one, so the positive result is unsupported);
//   - the actual value explicitly reports the expected state.
//
// MissingAttribute results can never contradict themselves because their actual
// value states that the attribute is absent, which is consistent by definition.
func (e Evidence) HasContradiction() bool {
	expected := strings.TrimSpace(e.KeyExpectedValue)
	actual := strings.TrimSpace(e.KeyActualValue)
	if expected == "" || actual == "" {
		return false
	}
	if e.IssueType == model.IssueTypeMissingAttribute {
		return false
	}
	if strings.EqualFold(expected, actual) {
		return true
	}
	return expectedActualOverlap(expected, actual)
}

// expectedActualOverlap looks for the common "is equal 'X'" / "is not equal
// 'X'" phrasing emitted by KICS queries. If both sentences describe the same
// value the evidence is contradictory.
func expectedActualOverlap(expected, actual string) bool {
	const equalMarker = "is equal '"
	expectedIdx := strings.Index(expected, equalMarker)
	actualIdx := strings.Index(actual, equalMarker)
	if expectedIdx == -1 || actualIdx == -1 {
		return false
	}
	expectedValue := quotedValue(expected[expectedIdx:])
	actualValue := quotedValue(actual[actualIdx:])
	return expectedValue != "" && strings.EqualFold(expectedValue, actualValue)
}

func quotedValue(segment string) string {
	open := strings.Index(segment, "'")
	if open == -1 {
		return ""
	}
	rest := segment[open+1:]
	close := strings.Index(rest, "'")
	if close == -1 {
		return ""
	}
	return rest[:close]
}

// reachability is the second scoring axis. A result whose evidence points at a
// concrete located line is reachable, a result on an unknown/unresolved location
// is only partially reachable, and a result without any path is unreachable.
type reachability int

const (
	reachabilityUnreachable reachability = iota
	reachabilityPartial
	reachabilityReachable
)

// reachabilityScore mirrors the evidence weights so the reachability axis keeps
// the same 0-100 scale.
const (
	reachabilityReachableScore = 15
	reachabilityPartialScore   = 8
	reachabilityNoneScore      = 0
)

func (e Evidence) reachability() reachability {
	located := e.hasLocatedLine()
	hasPath := strings.TrimSpace(e.ResolvedFile) != "" ||
		meaningfulName(e.ResourceType) ||
		meaningfulName(e.ResourceName)
	switch {
	case located && hasPath:
		return reachabilityReachable
	case hasPath:
		return reachabilityPartial
	default:
		return reachabilityUnreachable
	}
}

func (r reachability) score() int {
	switch r {
	case reachabilityReachable:
		return reachabilityReachableScore
	case reachabilityPartial:
		return reachabilityPartialScore
	default:
		return reachabilityNoneScore
	}
}

// Result is the evaluated confidence of a single result.
type Result struct {
	Score           int
	Tier            model.ConfidenceTier
	EvidenceCount   int
	Contradiction   bool
	Reachability    model.ConfidenceReachability
	ReachableScore  int
	ResourceRepeats int
}

// Evaluate computes the confidence of one result. resourceRepeats is the number
// of results sharing the same resource (file + resource type + resource name);
// pass 1 when no duplication is known. Repeated findings on one resource dilute
// confidence because a noisy query typically flags the same object several times.
func Evaluate(evidence Evidence, resourceRepeats int) Result {
	if resourceRepeats < 1 {
		resourceRepeats = 1
	}

	score := 0
	if strings.TrimSpace(evidence.SearchKey) != "" {
		score += weightSearchKey
	}
	if strings.TrimSpace(evidence.KeyActualValue) != "" {
		score += weightActualValue
	}
	if strings.TrimSpace(evidence.KeyExpectedValue) != "" {
		score += weightExpectedValue
	}
	if strings.TrimSpace(evidence.SearchValue) != "" {
		score += weightSearchValue
	}
	if evidence.hasLocatedLine() {
		score += weightLineLocated
	}
	if evidence.hasIssueType() {
		score += weightIssueType
	}

	reach := evidence.reachability()
	score += reach.score()

	contradiction := evidence.HasContradiction()
	if contradiction {
		score -= contradictionPenalty
	}

	// Repeated findings on the same resource progressively dilute confidence.
	// Each additional result on the resource costs 10% of the current score and
	// the dilution never removes more than 40%, so the resource keeps a floor.
	if resourceRepeats > 1 {
		dilution := (resourceRepeats - 1) * (score / 10)
		if maxDilution := score * 2 / 5; dilution > maxDilution {
			dilution = maxDilution
		}
		score -= dilution
	}

	score = clamp(score)

	return Result{
		Score:           score,
		Tier:            TierFor(score, contradiction),
		EvidenceCount:   evidence.evidenceCount(),
		Contradiction:   contradiction,
		Reachability:    reach.model(),
		ReachableScore:  reach.score(),
		ResourceRepeats: resourceRepeats,
	}
}

// TierFor maps a score to an ordered confidence tier. Contradictory evidence is
// never ranked above Medium regardless of the raw score.
func TierFor(score int, contradiction bool) model.ConfidenceTier {
	score = clamp(score)
	switch {
	case score >= thresholdHigh && !contradiction:
		return model.ConfidenceTierHigh
	case score >= thresholdMedium:
		return model.ConfidenceTierMedium
	case score >= thresholdLow:
		return model.ConfidenceTierLow
	default:
		return model.ConfidenceTierNone
	}
}

// IsLow reports whether a tier must be isolated from the main triage output.
func IsLow(tier model.ConfidenceTier) bool {
	return tier == model.ConfidenceTierLow || tier == model.ConfidenceTierNone
}

func clamp(score int) int {
	if score > maxScore {
		return maxScore
	}
	if score < minScore {
		return minScore
	}
	return score
}

func (r reachability) model() model.ConfidenceReachability {
	switch r {
	case reachabilityReachable:
		return model.ReachabilityReachable
	case reachabilityPartial:
		return model.ReachabilityPartial
	default:
		return model.ReachabilityUnreachable
	}
}
