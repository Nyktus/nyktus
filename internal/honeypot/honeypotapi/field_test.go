// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package honeypotapi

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
		`{"service": "ftp", "name": "a"}`:                          "service",
		`{"service": "ssh", "name": " a"}`:                         "name",
		`{"service": "ssh", "name": "a", "notes": "\u0000"}`:       "notes",
		`{"service": "ssh", "name": "a", "techniques": ["T9999"]}`: "techniques",
		`{"service": "ssh", "name": "a", "severity": "urgent"}`:    "severity",
	} {
		rec := f.serve(t, f.h.Create, http.MethodPost, "/api/v1/honeypots", "", body)
		if got := errorOf(t, rec); rec.Code != http.StatusBadRequest || got.Code != "invalid_request" || got.Field != field {
			t.Errorf("POST %s: %d %s, want 400 invalid_request with the field %s", body, rec.Code, rec.Body, field)
		}
	}
}

type apiError struct{ Code, Field string }

func errorOf(t *testing.T, rec *httptest.ResponseRecorder) apiError {
	t.Helper()
	return decode[struct{ Error apiError }](t, rec).Error
}
