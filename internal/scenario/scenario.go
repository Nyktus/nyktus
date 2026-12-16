// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package scenario manages scenarios: groups of decoys that tell one story,
// so that their events are correlated into one incident.
//
// A scenario holds the deceptions of the catalog that joined it: nothing of
// them is stored but their identifiers, because the guide, the files and the
// slots of a deception are read from the catalog when they are shown. A
// deception joins a scenario at most once. Applying a deception creates a
// scenario with it and, if asked, the honeytokens and honeypots that the
// deception asks for; adding a deception extends an existing one, and removing
// one only ends the assignment. Every operation that extends a scenario locks
// it first.
//
// A honeytoken joins or leaves a scenario also through its own operation in
// package honeytoken. Name and notes of a scenario are inventory, like those
// of a honeytoken, and stay out of logs and the audit log. HTTP lives in
// scenarioapi.
package scenario

import (
	"errors"
	"log/slog"
	"slices"
	"time"

	"nyktus.org/nyktus/internal/platform/text"
)

// ResourceType names scenarios where other records refer to them, such as
// audit entries and incidents.
const ResourceType = "scenario"

// Limits of the fields of a scenario, as the database enforces them.
const (
	MaxNameLength  = 100
	MaxNotesLength = 2000
)

// Names of the fields of a change, as recorded in the audit log.
const (
	FieldName  = "name"
	FieldNotes = "notes"
	// FieldDeceptions is the field that adding or removing a deception
	// changes.
	FieldDeceptions = "deceptions"
)

// Validation errors.
var (
	ErrInvalidName    = errors.New("invalid scenario name")
	ErrInvalidNotes   = errors.New("invalid scenario notes")
	ErrInvalidRemoval = errors.New("invalid removal of the resources of a scenario")
)

// Scenario is a stored scenario.
type Scenario struct {
	ID    string
	Name  string
	Notes string
	// Deceptions are the deceptions of the catalog that joined the scenario,
	// in the order they joined; none for a scenario put together by hand. The
	// catalog may no longer know one of them.
	Deceptions []AppliedDeception
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// AppliedDeception is a deception that joined a scenario.
type AppliedDeception struct {
	// DeceptionID is the identifier of the deception in the catalog.
	DeceptionID string    `json:"deception_id"`
	CreatedAt   time.Time `json:"created_at"`
}

// LogValue names the scenario by its identifier. Its name and notes are
// inventory and stay out of logs.
func (s Scenario) LogValue() slog.Value {
	return slog.GroupValue(slog.String("id", s.ID))
}

// Spec describes a scenario to create.
type Spec struct {
	Name  string
	Notes string
}

func (s Spec) validate() error {
	if err := ValidateName(s.Name); err != nil {
		return err
	}
	return ValidateNotes(s.Notes)
}

// Change describes changes to a scenario. A nil field stays as it is. Its
// deceptions change only through their own operations.
type Change struct {
	Name  *string
	Notes *string
}

// IsEmpty reports whether c changes nothing.
func (c Change) IsEmpty() bool {
	return c.Name == nil && c.Notes == nil
}

func (c Change) validate() error {
	if c.Name != nil {
		if err := ValidateName(*c.Name); err != nil {
			return err
		}
	}
	if c.Notes != nil {
		return ValidateNotes(*c.Notes)
	}
	return nil
}

// ValidateName accepts a name of 1 to MaxNameLength characters, as
// text.ValidName describes.
func ValidateName(s string) error {
	if !text.ValidName(s, MaxNameLength) {
		return ErrInvalidName
	}
	return nil
}

// ValidateNotes accepts notes of up to MaxNotesLength characters, as
// text.ValidNotes describes.
func ValidateNotes(s string) error {
	if !text.ValidNotes(s, MaxNotesLength) {
		return ErrInvalidNotes
	}
	return nil
}

// Removal says what happens to the resources of a scenario that is deleted.
type Removal string

// Removals of the resources of a scenario.
const (
	// RemovalKeep detaches the resources: they stay and stand alone.
	RemovalKeep Removal = "keep"
	// RemovalDelete deletes the resources with the scenario.
	RemovalDelete Removal = "delete"
)

// Removals lists every removal.
var Removals = []Removal{RemovalKeep, RemovalDelete}

// Valid reports whether r is a known removal.
func (r Removal) Valid() bool {
	return slices.Contains(Removals, r)
}

// ResourceRemovals says what happens to each kind of resource of a scenario
// that is deleted.
type ResourceRemovals struct {
	Honeytokens Removal
	Honeypots   Removal
}

// Removed lists the resources of a deleted scenario by what happened to them.
type Removed struct {
	// DeletedHoneytokens and DetachedHoneytokens are the identifiers of the
	// honeytokens that were deleted or detached.
	DeletedHoneytokens  []string
	DetachedHoneytokens []string
	// DeletedHoneypots and DetachedHoneypots are those of the honeypots.
	DeletedHoneypots  []string
	DetachedHoneypots []string
}
