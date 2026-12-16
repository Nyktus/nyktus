// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package honeytokenapi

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
		`{"type": "qr_code", "name": "a"}`:                                        "type",
		`{"type": "web_url", "name": " a"}`:                                       "name",
		`{"type": "web_url", "name": "a", "notes": "\u0000"}`:                     "notes",
		`{"type": "web_url", "name": "a", "redirect_url": "javascript:x"}`:        "redirect_url",
		`{"type": "web_image", "name": "a", "redirect_url": "https://a.example"}`: "redirect_url",
		`{"type": "web_url", "name": "a", "techniques": ["T9999"]}`:               "techniques",
		`{"type": "web_url", "name": "a", "techniques": ["T1003.001"]}`:           "techniques",
		`{"type": "web_url", "name": "a", "severity": "urgent"}`:                  "severity",
		`{"type": "web_url", "name": "a", "scenario_id": "not-a-uuid"}`:           "scenario_id",
	} {
		rec := f.serve(t, f.h.Create, http.MethodPost, "/api/v1/honeytokens", "", body)
		if got := errorOf(t, rec); rec.Code != http.StatusBadRequest || got.Code != "invalid_request" || got.Field != field {
			t.Errorf("POST %s: %d %s, want 400 invalid_request with the field %s", body, rec.Code, rec.Body, field)
		}
	}
	h := f.create(t, `{"type": "web_url", "name": "a"}`)
	rec := f.serve(t, f.h.Update, http.MethodPatch, "/", h.ID, `{}`)
	if got := errorOf(t, rec); rec.Code != http.StatusBadRequest || got.Field != "" {
		t.Errorf("PATCH {}: %d %s, want 400 without a field, because the request as a whole changes nothing", rec.Code, rec.Body)
	}

	// The parameters of the list name themselves; one that the list does not
	// accept does not, because the client chose it.
	for query, field := range map[string]string{
		"type=qr_code":  "type",
		"enabled=yes":   "enabled",
		"scenario_id=x": "scenario_id",
		"limit=0":       "limit",
		"cursor=x":      "cursor",
		"name=a":        "",
	} {
		rec := f.serve(t, f.h.List, http.MethodGet, "/api/v1/honeytokens?"+query, "", "")
		if got := errorOf(t, rec); rec.Code != http.StatusBadRequest || got.Code != "invalid_request" || got.Field != field {
			t.Errorf("GET ?%s: %d %s, want 400 invalid_request with the field %q", query, rec.Code, rec.Body, field)
		}
	}
}

type apiError struct{ Code, Field string }

func errorOf(t *testing.T, rec *httptest.ResponseRecorder) apiError {
	t.Helper()
	return decode[struct{ Error apiError }](t, rec).Error
}
