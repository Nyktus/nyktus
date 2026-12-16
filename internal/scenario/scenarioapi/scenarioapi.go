// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package scenarioapi serves the scenarios of the team. The routes must require
// the permissions scenarios:read and scenarios:write; deleting the resources of
// a scenario with it needs those of the resources as well.
package scenarioapi

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"nyktus.org/nyktus/internal/audit"
	"nyktus.org/nyktus/internal/auth/access"
	"nyktus.org/nyktus/internal/platform/httpx"
	"nyktus.org/nyktus/internal/scenario"
)

// defaultPageSize is the page size if the request names none.
const defaultPageSize = 50

// maxBodyBytes bounds the requests: notes of 2000 characters, even with every
// character escaped in JSON, fit with room to spare.
const maxBodyBytes = 64 << 10

// paramHoneytokens and paramHoneypots choose what the deletion of a scenario
// does with its honeytokens and honeypots.
const (
	paramHoneytokens = "honeytokens"
	paramHoneypots   = "honeypots"
)

// Handler serves the scenarios.
type Handler struct {
	logger *slog.Logger
	db     scenario.DB
}

// NewHandler returns the handlers of the scenarios.
func NewHandler(logger *slog.Logger, d scenario.DB) *Handler {
	if logger == nil || d == nil {
		panic("scenarioapi: handler needs a logger and a database")
	}
	return &Handler{logger: logger, db: d}
}

// response is the representation of a scenario. Its resources are listed
// through their own lists, filtered by the scenario.
type response struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Notes     string    `json:"notes"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func toResponse(s scenario.Scenario) response {
	return response{ID: s.ID, Name: s.Name, Notes: s.Notes, CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt}
}

type listResponse struct {
	Scenarios  []response `json:"scenarios"`
	NextCursor string     `json:"next_cursor,omitempty"`
}

// List handles GET /api/v1/scenarios.
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	q, ok := httpx.DecodeListQuery(w, r, defaultPageSize, scenario.MaxPageSize)
	if !ok {
		return
	}
	var after *scenario.Cursor
	if q.After != nil {
		after = &scenario.Cursor{CreatedAt: q.After.Time, ID: q.After.ID}
	}
	list, next, err := scenario.NewStore(h.db).List(r.Context(), q.Limit, after)
	if err != nil {
		httpx.ServerError(w, r, h.logger, "scenario: list", err)
		return
	}
	resp := listResponse{Scenarios: make([]response, 0, len(list))}
	for _, s := range list {
		resp.Scenarios = append(resp.Scenarios, toResponse(s))
	}
	if next != nil {
		resp.NextCursor = httpx.EncodeCursor(httpx.Cursor{Time: next.CreatedAt, ID: next.ID})
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}

// Get handles GET /api/v1/scenarios/{id}.
func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	s, err := scenario.NewStore(h.db).Get(r.Context(), r.PathValue("id"))
	if err != nil {
		h.writeError(w, r, "scenario: get", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toResponse(s))
}

// createRequest is the request to create a scenario. The optional members
// reject null, as in a change, so that null never silently means the default.
type createRequest struct {
	Name  string                 `json:"name"`
	Notes httpx.Optional[string] `json:"notes"`
}

// Create handles POST /api/v1/scenarios.
func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	p, ok := h.principal(w, r)
	if !ok {
		return
	}
	var req createRequest
	if !httpx.DecodeJSON(w, r, &req, maxBodyBytes) {
		return
	}
	s, err := scenario.Create(r.Context(), h.db, p.Actor(), scenario.Spec{
		Name:  req.Name,
		Notes: req.Notes.Value,
	})
	if err != nil {
		h.writeError(w, r, "scenario: create", err)
		return
	}
	h.logger.InfoContext(r.Context(), "scenario: created", slog.Any("scenario", s))
	httpx.WriteJSON(w, http.StatusCreated, toResponse(s))
}

// updateRequest lists every field that a change may contain. The resources of
// the scenario are not among them: they join and leave it through operations of
// their own.
type updateRequest struct {
	Name  httpx.Optional[string] `json:"name"`
	Notes httpx.Optional[string] `json:"notes"`
}

// Update handles PATCH /api/v1/scenarios/{id}.
func (h *Handler) Update(w http.ResponseWriter, r *http.Request) {
	p, ok := h.principal(w, r)
	if !ok {
		return
	}
	var req updateRequest
	if !httpx.DecodeJSON(w, r, &req, maxBodyBytes) {
		return
	}
	c := scenario.Change{
		Name:  req.Name.Ptr(),
		Notes: req.Notes.Ptr(),
	}
	if c.IsEmpty() {
		invalid(w, r, "", "request must change name or notes")
		return
	}
	s, err := scenario.Update(r.Context(), h.db, p.Actor(), r.PathValue("id"), c)
	if err != nil {
		h.writeError(w, r, "scenario: update", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toResponse(s))
}

// Delete handles DELETE /api/v1/scenarios/{id}. The parameters honeytokens and
// honeypots choose whether its honeytokens and honeypots are deleted with it or
// stay alone, which is the default: a deleted honeytoken that is still placed
// or a deleted honeypot whose sensor still runs records nothing. Deleting the
// honeytokens also requires honeytokens:write, and deleting the honeypots
// honeypots:write: only these permissions put them into a scenario.
func (h *Handler) Delete(w http.ResponseWriter, r *http.Request) {
	p, ok := h.principal(w, r)
	if !ok {
		return
	}
	query, ok := httpx.DecodeQuery(w, r, paramHoneytokens, paramHoneypots)
	if !ok {
		return
	}
	removals := scenario.ResourceRemovals{Honeytokens: scenario.RemovalKeep, Honeypots: scenario.RemovalKeep}
	for _, p := range []struct {
		name    string
		removal *scenario.Removal
	}{{paramHoneytokens, &removals.Honeytokens}, {paramHoneypots, &removals.Honeypots}} {
		name, removal := p.name, p.removal
		if v, ok := query[name]; ok {
			if !scenario.Removal(v).Valid() {
				invalid(w, r, name, name+" must be keep or delete")
				return
			}
			*removal = scenario.Removal(v)
		}
	}
	if removals.Honeytokens == scenario.RemovalDelete && !h.allowed(w, r, p, deleteHoneytokens) {
		return
	}
	if removals.Honeypots == scenario.RemovalDelete && !h.allowed(w, r, p, deleteHoneypots) {
		return
	}
	removed, err := scenario.Delete(r.Context(), h.db, p.Actor(), r.PathValue("id"), removals)
	if err != nil {
		h.writeError(w, r, "scenario: delete", err)
		return
	}
	h.logger.InfoContext(r.Context(), "scenario: deleted", slog.String("scenario_id", r.PathValue("id")),
		slog.Int("honeytokens_deleted", len(removed.DeletedHoneytokens)),
		slog.Int("honeytokens_detached", len(removed.DetachedHoneytokens)),
		slog.Int("honeypots_deleted", len(removed.DeletedHoneypots)),
		slog.Int("honeypots_detached", len(removed.DetachedHoneypots)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// Permissions that a request needs beyond the one of its route: deleting the
// honeytokens or the honeypots of a scenario with it.
const (
	deleteHoneytokens httpx.Permission = "honeytokens:write"
	deleteHoneypots   httpx.Permission = "honeypots:write"
)

// allowed reports whether p holds perm, which the request needs beyond the
// permission of its route. A denial is recorded and answered as the authorizer
// does it, before anything is loaded, so that it reveals nothing about the
// scenario.
func (h *Handler) allowed(w http.ResponseWriter, r *http.Request, p access.Principal, perm httpx.Permission) bool {
	if p.Allowed(perm) {
		return true
	}
	err := audit.NewStore(h.db).RecordUnlessRepeated(r.Context(), audit.Entry{
		Action:  access.DeniedAction(perm),
		Outcome: audit.OutcomeDenied,
		Actor:   p.Actor(),
	}.WithRequest(r.Context()))
	if err != nil {
		httpx.ServerError(w, r, h.logger, "scenario: record denied request", err)
		return false
	}
	httpx.WriteError(w, r, http.StatusForbidden, httpx.CodeForbidden, "permission denied")
	return false
}

// principal returns the principal that the authorizer attached to the request.
// Without one, the route was registered without authentication, which is a
// wiring mistake.
func (h *Handler) principal(w http.ResponseWriter, r *http.Request) (access.Principal, bool) {
	p, ok := access.PrincipalFrom(r.Context())
	if !ok {
		httpx.ServerError(w, r, h.logger, "scenario: read principal", errors.New("no principal in the request context"))
	}
	return p, ok
}

// Rules of the fields, as the error responses state them.
var (
	nameRule    = fmt.Sprintf("name must have 1 to %d printable characters without leading or trailing spaces", scenario.MaxNameLength)
	notesRule   = fmt.Sprintf("notes must have at most %d characters; line breaks and tabs are the only control characters allowed", scenario.MaxNotesLength)
	removalRule = "honeytokens and honeypots must be keep or delete"
)

func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, op string, err error) {
	switch {
	case errors.Is(err, scenario.ErrNotFound):
		httpx.NotFound(w, r)
	case errors.Is(err, scenario.ErrInvalidName):
		invalid(w, r, "name", nameRule)
	case errors.Is(err, scenario.ErrInvalidNotes):
		invalid(w, r, "notes", notesRule)
	case errors.Is(err, scenario.ErrInvalidRemoval):
		invalid(w, r, "", removalRule)
	default:
		httpx.ServerError(w, r, h.logger, op, err)
	}
}

func invalid(w http.ResponseWriter, r *http.Request, field, message string) {
	httpx.InvalidField(w, r, field, message)
}
