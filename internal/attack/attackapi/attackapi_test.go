// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package attackapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"nyktus.org/nyktus/api"
	"nyktus.org/nyktus/internal/attack"
	"nyktus.org/nyktus/internal/platform/apispec"
)

func serve(t *testing.T, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	NewHandler().List(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil))
	return rec
}

// The list holds every technique that the validation accepts, ordered by
// identifier, with the name and the tactics of the embedded list.
func TestList_ReturnsEveryTechniqueInOrder(t *testing.T) {
	t.Parallel()

	rec := serve(t, "/api/v1/attack/techniques")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	var got listResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Version != attack.Version() || len(got.Techniques) != len(attack.All()) || len(got.Techniques) == 0 {
		t.Fatalf("version %q with %d techniques, want %q with %d", got.Version, len(got.Techniques), attack.Version(), len(attack.All()))
	}
	for i, tech := range got.Techniques {
		want, ok := attack.Lookup(tech.ID)
		if !ok || want.Name != tech.Name || !slices.Equal(want.Tactics, tech.Tactics) {
			t.Errorf("%s = %+v, want %+v", tech.ID, tech, want)
		}
		if i > 0 && got.Techniques[i-1].ID >= tech.ID {
			t.Errorf("%s follows %s; want ascending identifiers", tech.ID, got.Techniques[i-1].ID)
		}
	}
}

// The list takes no query: it is complete and in English only.
func TestList_TakesNoQuery(t *testing.T) {
	t.Parallel()

	for _, query := range []string{"?limit=10", "?%zz"} {
		if rec := serve(t, "/api/v1/attack/techniques"+query); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", query, rec.Code)
		}
	}
}

func TestList_MatchesTheSpecification(t *testing.T) {
	t.Parallel()

	schemas, err := apispec.ParseSchemas(api.OpenAPI())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range schemas.Check("AttackTechniqueList", serve(t, "/api/v1/attack/techniques").Body.Bytes()) {
		t.Error(p)
	}
	if !strings.Contains(serve(t, "/api/v1/attack/techniques").Header().Get("Cache-Control"), "no-store") {
		t.Error("the list is not sent with Cache-Control: no-store, as every answer of the API")
	}
}
