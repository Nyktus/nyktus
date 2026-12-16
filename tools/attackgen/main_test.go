// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden file")

// testSelection names the active techniques of the test bundle, in another
// order than the list, which is ordered by identifier.
var testSelection = []string{"T0001.001", "T0001"}

// A small bundle covers what the generator keeps, drops and derives: revoked
// and deprecated techniques are dropped, a sub-technique is named after its
// parent, tactics of other matrices are ignored, and tactics are named and
// ordered as in the matrix. Regenerate the golden file with
// go test ./tools/attackgen -update.
func TestGenerate_MatchesGoldenFile(t *testing.T) {
	t.Parallel()

	bundle, err := os.ReadFile(filepath.Join("testdata", "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := generate(bundle, "1.0", testSelection)
	if err != nil {
		t.Fatalf("generate() error = %v", err)
	}
	golden := filepath.Join("testdata", "techniques.golden.json")
	if *update {
		if err := os.WriteFile(golden, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(filepath.Join("testdata", "techniques.golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("generate() =\n%s\nwant\n%s", got, want)
	}
}

func TestGenerate_RejectsInconsistentBundles(t *testing.T) {
	t.Parallel()

	bundle, err := os.ReadFile(filepath.Join("testdata", "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(string) string{
		"other version": func(s string) string {
			return strings.Replace(s, `"x_mitre_version": "1.0"`, `"x_mitre_version": "1.1"`, 1)
		},
		"no parent": func(s string) string { return strings.Replace(s, `"T0001"}]`, `"T0004"}]`, 1) },
		"unknown tactic": func(s string) string {
			return strings.Replace(s, `"phase_name": "credential-access"}]`, `"phase_name": "impact"}]`, 1)
		},
		"sub-technique flag": func(s string) string {
			return strings.Replace(s, `"x_mitre_is_subtechnique": true`, `"x_mitre_is_subtechnique": false`, 1)
		},
		"duplicate identifier": func(s string) string {
			return strings.Replace(strings.Replace(s, `"T0002"`, `"T0001"`, 1), `"revoked": true`, `"revoked": false`, 1)
		},
		"malformed identifier": func(s string) string { return strings.Replace(s, `"T0001.001"`, `"T1.1"`, 1) },
		"unknown matrix tactic": func(s string) string {
			return strings.Replace(s, `"x-mitre-tactic--initial", `, `"x-mitre-tactic--other", `, 1)
		},
	} {
		changed := change(string(bundle))
		if changed == string(bundle) {
			t.Fatalf("%s: the change does not apply to the fixture", name)
		}
		if _, err := generate([]byte(changed), "1.0", testSelection); err == nil {
			t.Errorf("%s: generate() error = nil, want an error", name)
		}
	}
}

func TestRun_RejectsABundleWithAnotherDigest(t *testing.T) {
	t.Parallel()

	out := filepath.Join(t.TempDir(), "techniques.json")
	if err := run(t.Context(), filepath.Join("testdata", "bundle.json"), "selection.txt", out); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Errorf("run() error = %v, want a digest mismatch", err)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("run() wrote %s despite the mismatch", out)
	}
}

// The embedded list must come from the pinned version, so that a change of the
// pin without a new list, or the reverse, fails.
func TestEmbeddedList_HasThePinnedVersion(t *testing.T) {
	t.Parallel()

	b, err := os.ReadFile(filepath.Join("..", "..", "internal", "attack", "techniques.json"))
	if err != nil {
		t.Fatal(err)
	}
	var l struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(b, &l); err != nil {
		t.Fatal(err)
	}
	if l.Version != version {
		t.Errorf("embedded list has version %q, generator pins %q; run go run ./tools/attackgen", l.Version, version)
	}
	if !strings.Contains(bundleURL, "/v"+version+"/") {
		t.Errorf("bundle URL %s does not name the tag of version %s", bundleURL, version)
	}
}

// The selection keeps what it names and nothing else, and a technique that it
// names but the bundle lacks, revoked or deprecated fails the generation.
func TestGenerate_KeepsTheSelection(t *testing.T) {
	t.Parallel()

	bundle, err := os.ReadFile(filepath.Join("testdata", "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := generate(bundle, "1.0", []string{"T0001"})
	if err != nil {
		t.Fatalf("generate() error = %v", err)
	}
	var l struct {
		Techniques []technique `json:"techniques"`
	}
	if err := json.Unmarshal(got, &l); err != nil || len(l.Techniques) != 1 || l.Techniques[0].ID != "T0001" {
		t.Errorf("generate(T0001) = %s, %v; want T0001 alone", got, err)
	}
	for name, selection := range map[string][]string{
		"missing":    {"T0001", "T0009"},
		"revoked":    {"T0002"},
		"deprecated": {"T0003"},
	} {
		if _, err := generate(bundle, "1.0", selection); err == nil || !strings.Contains(err.Error(), "the selection names") {
			t.Errorf("%s: generate() error = %v, want the technique named", name, err)
		}
	}
}

func TestParseSelection_ReadsIdentifiersAndComments(t *testing.T) {
	t.Parallel()

	got, err := parseSelection("# Discovery\nT1046\n\n  T1087.002  \n# Lateral Movement\nT1021.004\n")
	if err != nil || strings.Join(got, ",") != "T1046,T1087.002,T1021.004" {
		t.Errorf("parseSelection() = %v, %v", got, err)
	}
	for _, text := range []string{"", "# only a comment\n", "T1046\nT1046\n", "T1046 Network Service Discovery\n", "t1046\n"} {
		if _, err := parseSelection(text); err == nil {
			t.Errorf("parseSelection(%q) error = nil, want an error", text)
		}
	}
}

// The embedded list holds exactly the techniques of the selection, so that a
// change of the selection without a new list, or the reverse, fails.
func TestEmbeddedList_HoldsTheSelection(t *testing.T) {
	t.Parallel()

	text, err := os.ReadFile("selection.txt")
	if err != nil {
		t.Fatal(err)
	}
	selection, err := parseSelection(string(text))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "internal", "attack", "techniques.json"))
	if err != nil {
		t.Fatal(err)
	}
	var l struct {
		Techniques []technique `json:"techniques"`
	}
	if err := json.Unmarshal(b, &l); err != nil {
		t.Fatal(err)
	}
	var embedded []string
	for _, t := range l.Techniques {
		embedded = append(embedded, t.ID)
	}
	slices.Sort(selection)
	if !slices.Equal(embedded, selection) {
		t.Errorf("the embedded list has %d techniques and differs from the %d of the selection; run go run ./tools/attackgen",
			len(embedded), len(selection))
	}
}
