package baseline

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Finding is the minimal view of a scan result needed to match suppressions.
// It is satisfied by any finding representation (e.g. model.Vulnerability)
// via a trivial field copy, keeping this package dependency free.
type Finding struct {
	QueryID      string
	SimilarityID string
	FileName     string
}

// ResolvedSet is the flat suppression table produced by resolving a baseline
// at load time. Inheritance has already been applied: inherited rows carry
// their InheritedFrom source, expired rows have been dropped, and every row
// applies to the current project. Rows are indexed for O(1) matching.
type ResolvedSet struct {
	ProjectID string
	rows      []Suppression
	bySimID   map[string][]int
	byQueryID map[string][]int
}

// Len returns the number of effective suppressions in the set.
func (s *ResolvedSet) Len() int { return len(s.rows) }

// All returns the flat rows of the table (suppression, scope, inheritance
// source, expiry) in resolution order: local rows first, then inherited.
func (s *ResolvedSet) All() []Suppression { return s.rows }

// Match returns the first suppression that applies to the finding.
func (s *ResolvedSet) Match(f Finding) (Suppression, bool) {
	if f.SimilarityID != "" {
		for _, idx := range s.bySimID[f.SimilarityID] {
			if s.rows[idx].matches(f) {
				return s.rows[idx], true
			}
		}
	}
	for _, idx := range s.byQueryID[f.QueryID] {
		if s.rows[idx].matches(f) {
			return s.rows[idx], true
		}
	}
	return Suppression{}, false
}

// IsSuppressed reports whether the finding is suppressed in this set.
func (s *ResolvedSet) IsSuppressed(f Finding) bool {
	_, ok := s.Match(f)
	return ok
}

// Resolve flattens a baseline and its already-loaded parent baselines into
// the effective suppression set for the current project.
//
// Scope resolution rules:
//   - local rows always apply, regardless of scope;
//   - from each parent, only rows defined in that parent itself
//     (InheritedFrom == "") with ScopeShared are inherited — this caps
//     inheritance at exactly one level and makes cycles impossible, since
//     parents are never resolved recursively;
//   - expired rows are dropped everywhere;
//   - a local row shadows an inherited row with the same ID.
//
// now is the reference time for expiry; pass the zero Time to use time.Now().
// The work is a single pass over all rows, so resolving tens of thousands of
// suppressions takes well under a millisecond per thousand rows.
func Resolve(b *Baseline, parents []*Baseline, now time.Time) *ResolvedSet {
	if now.IsZero() {
		now = time.Now()
	}
	set := &ResolvedSet{
		ProjectID: b.ProjectID,
		bySimID:   make(map[string][]int),
		byQueryID: make(map[string][]int),
	}
	seen := make(map[string]struct{}, len(b.Suppressions))

	add := func(s Suppression) {
		if _, dup := seen[s.ID]; dup {
			return
		}
		seen[s.ID] = struct{}{}
		idx := len(set.rows)
		set.rows = append(set.rows, s)
		if s.SimilarityID != "" {
			set.bySimID[s.SimilarityID] = append(set.bySimID[s.SimilarityID], idx)
		}
		if s.QueryID != "" {
			set.byQueryID[s.QueryID] = append(set.byQueryID[s.QueryID], idx)
		}
	}

	for _, s := range b.Suppressions {
		if s.Expired(now) {
			continue
		}
		add(s)
	}
	for _, parent := range parents {
		source := parent.ProjectID
		for _, s := range parent.Suppressions {
			if s.InheritedFrom != "" || s.Scope != ScopeShared || s.Expired(now) {
				continue
			}
			s.InheritedFrom = source
			add(s)
		}
	}
	return set
}

// legacyEntry is one row of the legacy (version 1) baseline format: a bare
// JSON array of suppressed results.
type legacyEntry struct {
	QueryID      string `json:"queryID"`
	SimilarityID string `json:"similarityID"`
	FileName     string `json:"fileName"`
	Line         int    `json:"line"`
}

// Parse decodes a baseline document, transparently upgrading the legacy
// array format: legacy entries become ScopeProject suppressions with no
// expiry, so an old baseline never leaks its suppressions into other
// projects. The document is normalized and validated.
func Parse(data []byte) (*Baseline, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty baseline document")
	}
	b := &Baseline{}
	if trimmed[0] == '[' {
		var legacy []legacyEntry
		if err := json.Unmarshal(trimmed, &legacy); err != nil {
			return nil, fmt.Errorf("decoding legacy baseline: %w", err)
		}
		b.Version = 1
		for _, e := range legacy {
			b.Suppressions = append(b.Suppressions, Suppression{
				QueryID:      e.QueryID,
				SimilarityID: e.SimilarityID,
				FileName:     e.FileName,
				Scope:        ScopeProject,
			})
		}
	} else if err := json.Unmarshal(trimmed, b); err != nil {
		return nil, fmt.Errorf("decoding baseline: %w", err)
	}
	if err := b.normalize(); err != nil {
		return nil, err
	}
	return b, nil
}

// Encode serializes the baseline in the current structured format.
func Encode(b *Baseline) ([]byte, error) {
	if b.Version < FormatVersion {
		upgraded := *b
		upgraded.Version = FormatVersion
		b = &upgraded
	}
	out, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encoding baseline: %w", err)
	}
	return out, nil
}

// LoadFile reads a baseline from disk and resolves it into a flat suppression
// set. Parent baselines referenced by "inherits" are loaded (paths resolve
// relative to the baseline's directory) but are not themselves resolved:
// inheritance is exactly one level deep. now is the expiry reference time;
// pass the zero Time to use time.Now().
func LoadFile(path string, now time.Time) (*Baseline, *ResolvedSet, error) {
	b, err := ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	parents := make([]*Baseline, 0, len(b.Inherits))
	for _, ref := range b.Inherits {
		parentPath := ref.Path
		if !filepath.IsAbs(parentPath) {
			parentPath = filepath.Join(filepath.Dir(path), parentPath)
		}
		parent, err := ReadFile(parentPath)
		if err != nil {
			return nil, nil, fmt.Errorf("loading inherited baseline %q: %w", ref.Path, err)
		}
		if parent.ProjectID == "" {
			parent.ProjectID = ref.ProjectID
		}
		parents = append(parents, parent)
	}
	return b, Resolve(b, parents, now), nil
}

// ReadFile reads and parses a single baseline file without resolving
// inheritance.
func ReadFile(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading baseline %q: %w", path, err)
	}
	return Parse(data)
}

// SaveFile writes the baseline to disk in the current structured format.
func SaveFile(b *Baseline, path string) error {
	data, err := Encode(b)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}
