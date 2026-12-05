// Package baseline implements scoped suppressions for KICS scan baselines.
//
// A baseline file records findings that were reviewed and deliberately
// suppressed. Historically every suppression in a baseline was copied or
// inherited verbatim into new projects, so a brand-new project started with
// every historical finding already suppressed. This package adds scoping and
// inheritance rules on top of the baseline format:
//
//   - Every suppression carries a Scope. ScopeProject (the default, and the
//     scope assumed for legacy entries) keeps the suppression local to the
//     project that owns the baseline. ScopeShared allows the suppression to
//     be inherited by baselines that explicitly declare an "inherits" edge.
//   - Inheritance is resolved at load time into a flat set and is limited to
//     exactly one level: only suppressions defined in the parent baseline
//     itself (InheritedFrom == "") are considered, so entries a parent
//     inherited from its own parents never propagate further.
//   - Moving a suppression to another project always requires an explicit
//     copy (see Baseline.Import); inheritance never crosses projects
//     implicitly.
//   - Suppressions may carry an expiry (ExpiresAt). Expired suppressions are
//     dropped from the resolved set at load time and can be removed from the
//     file with Baseline.Prune, which also removes suppressions pointing at
//     rules that no longer exist.
//
// The resolved set is the "suppression / scope / inherited-from / expiry"
// table: each row is a Suppression and the set is flat because all
// inheritance has already been resolved when the table is built.
//
// The on-disk format is backward compatible: a legacy baseline (a bare JSON
// array of {queryID, similarityID, fileName} entries) still loads, with every
// entry defaulting to ScopeProject and no expiry.
package baseline

import (
	"crypto/sha1" //nolint:gosec // used for deterministic IDs, not security
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// FormatVersion is the version of the structured baseline format written by
// this package. Legacy (versionless, array-shaped) baselines are version 1.
const FormatVersion = 2

// Scope describes how far a suppression is allowed to travel.
type Scope string

const (
	// ScopeProject suppressions apply only to the project that owns the
	// baseline. They are never inherited and never leave the project
	// implicitly; moving one to another project requires an explicit copy.
	ScopeProject Scope = "project"
	// ScopeShared suppressions may be inherited by baselines that declare an
	// explicit "inherits" edge to this baseline, for at most one level.
	ScopeShared Scope = "shared"
)

// Suppression is one row of the suppression table: the suppressed item, its
// scope, its inheritance source and its expiry.
type Suppression struct {
	// ID uniquely identifies the suppression inside a baseline.
	ID string `json:"id"`
	// QueryID is the rule the suppression applies to. Required unless
	// SimilarityID is set.
	QueryID string `json:"queryID,omitempty"`
	// SimilarityID pins the suppression to one specific finding instance.
	SimilarityID string `json:"similarityID,omitempty"`
	// FileName optionally restricts the suppression to one file.
	FileName string `json:"fileName,omitempty"`
	// Scope controls inheritance. Empty means ScopeProject.
	Scope Scope `json:"scope,omitempty"`
	// InheritedFrom records the project ID of the baseline this suppression
	// was inherited from. Empty for suppressions defined locally. It is set
	// during load-time resolution and is what limits inheritance to one
	// level: entries with a non-empty InheritedFrom are never re-inherited.
	InheritedFrom string `json:"inheritedFrom,omitempty"`
	// ExpiresAt optionally makes the suppression lapse after a point in
	// time. Nil means the suppression never expires.
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	// Reason is free-form documentation for auditors.
	Reason string `json:"reason,omitempty"`
}

// Expired reports whether the suppression has lapsed at the given time. A
// suppression expires exactly at ExpiresAt.
func (s Suppression) Expired(now time.Time) bool {
	return s.ExpiresAt != nil && !s.ExpiresAt.After(now)
}

// normalize applies defaults (project scope) and derives an ID when missing.
func (s *Suppression) normalize() {
	if s.Scope == "" {
		s.Scope = ScopeProject
	}
	if s.ID == "" {
		s.ID = deriveID(*s)
	}
}

// validate checks the suppression is well formed.
func (s Suppression) validate() error {
	if s.QueryID == "" && s.SimilarityID == "" {
		return fmt.Errorf("suppression %q: either queryID or similarityID must be set", s.ID)
	}
	switch s.Scope {
	case ScopeProject, ScopeShared:
	default:
		return fmt.Errorf("suppression %q: invalid scope %q", s.ID, s.Scope)
	}
	return nil
}

// matches reports whether the suppression applies to the finding. Empty
// fields act as wildcards within the entry's scope.
func (s Suppression) matches(f Finding) bool {
	if s.SimilarityID != "" && s.SimilarityID != f.SimilarityID {
		return false
	}
	if s.QueryID != "" && s.QueryID != f.QueryID {
		return false
	}
	if s.QueryID == "" && s.SimilarityID == "" {
		return false
	}
	if s.FileName != "" && s.FileName != f.FileName {
		return false
	}
	return true
}

// deriveID builds a deterministic ID from the suppression's match criteria.
func deriveID(s Suppression) string {
	sum := sha1.Sum([]byte(s.QueryID + "|" + s.SimilarityID + "|" + s.FileName)) //nolint:gosec
	return "sup-" + hex.EncodeToString(sum[:])[:12]
}

// BaselineRef points at a parent baseline to inherit shared suppressions
// from. Path is resolved relative to the directory of the inheriting file.
type BaselineRef struct {
	ProjectID string `json:"projectID,omitempty"`
	Path      string `json:"path"`
}

// Baseline is the structured (version 2) baseline document.
type Baseline struct {
	Version      int           `json:"version"`
	ProjectID    string        `json:"projectID"`
	Inherits     []BaselineRef `json:"inherits,omitempty"`
	Suppressions []Suppression `json:"suppressions"`
}

// normalize defaults every suppression and validates the document.
func (b *Baseline) normalize() error {
	if b.Version == 0 {
		b.Version = FormatVersion
	}
	if b.Version > FormatVersion {
		return fmt.Errorf("unsupported baseline version %d (max supported: %d)", b.Version, FormatVersion)
	}
	for i := range b.Suppressions {
		b.Suppressions[i].normalize()
		if err := b.Suppressions[i].validate(); err != nil {
			return err
		}
	}
	return nil
}

// AddSuppression appends a locally defined suppression, normalizing it first.
// It returns the stored suppression (with defaults and ID applied).
func (b *Baseline) AddSuppression(s Suppression) (Suppression, error) {
	s.InheritedFrom = ""
	s.normalize()
	if err := s.validate(); err != nil {
		return Suppression{}, err
	}
	b.Suppressions = append(b.Suppressions, s)
	return s, nil
}

// Import explicitly copies a suppression from another project into this
// baseline. The copy is always reset to ScopeProject with no inheritance
// source: crossing project boundaries is only ever possible through this
// explicit operation, never implicitly through inheritance. The expiry is
// preserved so a lapsed suppression cannot be revived by copying.
func (b *Baseline) Import(s Suppression) (Suppression, error) {
	copied := Suppression{
		QueryID:      s.QueryID,
		SimilarityID: s.SimilarityID,
		FileName:     s.FileName,
		Scope:        ScopeProject,
		ExpiresAt:    s.ExpiresAt,
		Reason:       s.Reason,
	}
	return b.AddSuppression(copied)
}

// ErrNoSuchSuppression is returned when looking up an unknown suppression ID.
var ErrNoSuchSuppression = errors.New("no suppression with that ID")

// Remove deletes a locally defined suppression by ID. Inherited rows are
// owned by their source baseline and cannot be removed here.
func (b *Baseline) Remove(id string) error {
	for i, s := range b.Suppressions {
		if s.ID == id {
			if s.InheritedFrom != "" {
				return fmt.Errorf("suppression %q is inherited from %q and must be removed there", id, s.InheritedFrom)
			}
			b.Suppressions = append(b.Suppressions[:i], b.Suppressions[i+1:]...)
			return nil
		}
	}
	return ErrNoSuchSuppression
}
