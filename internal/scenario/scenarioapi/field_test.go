// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package scenarioapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A client shows the reason of a refusal at the field that it names.
func TestRejection_NamesTheField(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	for body, field := range map[string]string{
		`{"name": " a"}`:                                  "name",
		`{"name": "a", "notes": "\u0000"}`:                "notes",
		`{"name": "a", "engage_activities": ["EAC9999"]}`: "engage_activities",
	} {
		rec := f.serve(t, f.h.Create, http.MethodPost, "/api/v1/scenarios", "", body)
		if got := errorOf(t, rec); rec.Code != http.StatusBadRequest || got.Code != "invalid_request" || got.Field != field {
			t.Errorf("POST %s: %d %s, want 400 invalid_request with the field %s", body, rec.Code, rec.Body, field)
		}
	}

	rec := f.serve(t, f.h.Apply, http.MethodPost, "/", "remote-access", `{"name": "a", "language": "fr"}`)
	if got := errorOf(t, rec); rec.Code != http.StatusBadRequest || got.Field != "language" {
		t.Errorf("apply in French: %d %s, want 400 with the field language", rec.Code, rec.Body)
	}
	sc := f.create(t, `{"name": "s"}`)
	rec = f.serve(t, f.h.AddDeception, http.MethodPost, "/", sc.ID, `{"deception_id": "no-such-deception"}`)
	if got := errorOf(t, rec); rec.Code != http.StatusBadRequest || got.Field != "deception_id" {
		t.Errorf("add an unknown deception: %d %s, want 400 with the field deception_id", rec.Code, rec.Body)
	}
	rec = f.serve(t, f.h.Update, http.MethodPatch, "/", sc.ID, `{}`)
	if got := errorOf(t, rec); rec.Code != http.StatusBadRequest || got.Field != "" {
		t.Errorf("PATCH {}: %d %s, want 400 without a field", rec.Code, rec.Body)
	}
	rec = f.serve(t, f.h.List, http.MethodGet, "/api/v1/scenarios?limit=0", "", "")
	if got := errorOf(t, rec); rec.Code != http.StatusBadRequest || got.Field != "limit" {
		t.Errorf("GET ?limit=0: %d %s, want 400 with the field limit", rec.Code, rec.Body)
	}
}

type apiError struct{ Code, Field string }

func errorOf(t *testing.T, rec *httptest.ResponseRecorder) apiError {
	t.Helper()
	return decode[struct{ Error apiError }](t, rec).Error
}
