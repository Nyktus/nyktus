// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package incidentapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A client shows the reason of a refusal at the field that it names.
func TestRejection_NamesTheField(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	id := f.incident(t, resourceA, "open", time.Now().Add(-time.Hour))

	for body, field := range map[string]string{
		`{"status": "done"}`:                 "status",
		`{"severity_override": "urgent"}`:    "severity_override",
		`{"notes": "\u0000"}`:                "notes",
		`{"techniques_override": ["T9999"]}`: "techniques_override",
	} {
		rec := f.serve(t, f.h.UpdateIncident, http.MethodPatch, "/", id, body)
		if got := errorOf(t, rec); rec.Code != http.StatusBadRequest || got.Code != "invalid_request" || got.Field != field {
			t.Errorf("PATCH %s: %d %s, want 400 invalid_request with the field %s", body, rec.Code, rec.Body, field)
		}
	}
}

type apiError struct{ Code, Field string }

func errorOf(t *testing.T, rec *httptest.ResponseRecorder) apiError {
	t.Helper()
	return decode[struct{ Error apiError }](t, rec).Error
}
