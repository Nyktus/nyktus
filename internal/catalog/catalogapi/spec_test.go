// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package catalogapi

import (
	"slices"
	"testing"

	"nyktus.org/nyktus/api"
	"nyktus.org/nyktus/internal/catalog"
	"nyktus.org/nyktus/internal/honeypot"
	"nyktus.org/nyktus/internal/honeytoken"
	"nyktus.org/nyktus/internal/platform/apispec"
	"nyktus.org/nyktus/internal/severity"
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
		{"CatalogEngageList", serve(t, h.Engage, "/api/v1/catalog/engage").Body.Bytes()},
	} {
		for _, p := range schemas.Check(tt.schema, tt.body) {
			t.Error(p)
		}
	}
}

// Categories, kinds, formats and types live in code and in the
// specification; both must agree.
func TestSpecification_MatchesCode(t *testing.T) {
	t.Parallel()
	schemas, err := apispec.ParseSchemas(api.OpenAPI())
	if err != nil {
		t.Fatal(err)
	}
	detailProps := schemas["CatalogDeception"].Properties

	names := func(values any) []string {
		var out []string
		switch vs := values.(type) {
		case []catalog.Category:
			for _, v := range vs {
				out = append(out, string(v))
			}
		case []catalog.Format:
			for _, v := range vs {
				out = append(out, string(v))
			}
		case []honeypot.Service:
			for _, v := range vs {
				out = append(out, string(v))
			}
		case []honeytoken.Type:
			for _, v := range vs {
				out = append(out, string(v))
			}
		case []severity.Level:
			for _, v := range vs {
				out = append(out, string(v))
			}
		case []string:
			out = vs
		}
		slices.Sort(out)
		return out
	}
	sorted := func(s []string) []string { s = slices.Clone(s); slices.Sort(s); return s }

	for name, tt := range map[string]struct{ spec, code []string }{
		"category":         {schemas["CatalogDeceptionSummary"].Properties["category"].EnumStrings(), names(catalog.Categories)},
		"detail category":  {detailProps["category"].EnumStrings(), names(catalog.Categories)},
		"file format":      {detailProps["files"].Items.Properties["format"].EnumStrings(), names(catalog.Formats)},
		"honeytoken type":  {detailProps["honeytokens"].Items.Properties["type"].EnumStrings(), names(honeytoken.Types)},
		"severity":         {detailProps["honeytokens"].Items.Properties["severity"].EnumStrings(), names(severity.Suggested)},
		"honeypot service": {detailProps["honeypots"].Items.Properties["service"].EnumStrings(), names(honeypot.Services)},
	} {
		if !slices.Equal(sorted(tt.spec), tt.code) {
			t.Errorf("%s: specification %v, code %v", name, tt.spec, tt.code)
		}
	}
}
