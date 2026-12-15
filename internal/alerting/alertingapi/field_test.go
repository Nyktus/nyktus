// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package alertingapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A client shows the reason of a refusal at the field that it names, also a
// member of a nested object.
func TestRejection_NamesTheField(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	for body, field := range map[string]string{
		`{"name":"A","type":"sms","url":"` + hookURL + `","password":"` + password + `"}`:                                          "type",
		`{"name":" A","type":"slack","url":"` + hookURL + `","password":"` + password + `"}`:                                       "name",
		`{"name":"A","type":"slack","url":"http://hooks.example.com/x","password":"` + password + `"}`:                             "url",
		`{"name":"A","type":"webhook","url":"` + hookURL + `","header":{"name":"Host","value":"y"},"password":"` + password + `"}`: "header.name",
		`{"name":"A","type":"webhook","url":"` + hookURL + `","header":{"name":"X-T","value":" y"},"password":"` + password + `"}`: "header.value",
		`{"name":"A","type":"email","recipients":["SOC <soc@example.com>"],"password":"` + password + `"}`:                         "recipients",
	} {
		rec := f.serve(t, f.h.Create, http.MethodPost, "", body)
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
