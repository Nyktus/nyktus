// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package catalogapi

import (
	"slices"
	"testing"

	"nyktus.org/nyktus/api"
	"nyktus.org/nyktus/internal/catalog"
	"nyktus.org/nyktus/internal/platform/apispec"
)

// Every response matches its schema in the specification, which forbids
// undocumented members, so that a field added to the code fails until it is
// documented.
func TestResponses_MatchTheSpecification(t *testing.T) {
	t.Parallel()
	schemas, err := apispec.ParseSchemas(api.OpenAPI())
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(testCatalog(t))

	for _, tt := range []struct {
		schema string
		body   []byte
	}{
		{"CatalogDeceptionList", serve(t, h.List, "/api/v1/catalog/deceptions").Body.Bytes()},
		{"CatalogDeception", serve(t, h.Get, "/api/v1/catalog/deceptions/ssh", "id", "ssh").Body.Bytes()},
		{"CatalogDeception", serve(t, h.Get, "/api/v1/catalog/deceptions/notes", "id", "notes").Body.Bytes()},
	} {
		for _, p := range schemas.Check(tt.schema, tt.body) {
			t.Error(p)
		}
	}
}

// The formats of the files live in code and in the specification; both must
// agree.
func TestSpecification_MatchesCode(t *testing.T) {
	t.Parallel()
	schemas, err := apispec.ParseSchemas(api.OpenAPI())
	if err != nil {
		t.Fatal(err)
	}
	var code []string
	for _, f := range catalog.Formats {
		code = append(code, string(f))
	}
	spec := slices.Clone(schemas["CatalogDeception"].Properties["files"].Items.Properties["format"].EnumStrings())
	slices.Sort(spec)
	slices.Sort(code)
	if !slices.Equal(spec, code) {
		t.Errorf("file format: specification %v, code %v", spec, code)
	}
}
