// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package attackapi serves the techniques of MITRE ATT&CK that Nyktus offers,
// so that a client can show their names and let a person choose by name. The
// route must require the permission catalog:read: the list is reference data,
// the same in every installation, and holds no inventory.
package attackapi

import (
	"net/http"

	"nyktus.org/nyktus/internal/attack"
	"nyktus.org/nyktus/internal/platform/httpx"
)

// Handler serves the techniques.
type Handler struct{}

// NewHandler returns the handler of the techniques.
func NewHandler() *Handler {
	return &Handler{}
}

type technique struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Tactics []string `json:"tactics"`
}

type listResponse struct {
	Version    string      `json:"version"`
	Techniques []technique `json:"techniques"`
}

// List handles GET /api/v1/attack/techniques: every technique, ordered by
// identifier. The list is embedded reference data of MITRE, in English only,
// so it is complete, not paged and takes no query.
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	if _, ok := httpx.DecodeQuery(w, r); !ok {
		return
	}
	all := attack.All()
	resp := listResponse{Version: attack.Version(), Techniques: make([]technique, 0, len(all))}
	for _, t := range all {
		resp.Techniques = append(resp.Techniques, technique{ID: t.ID, Name: t.Name, Tactics: t.Tactics})
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}
