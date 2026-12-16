// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package catalog

import (
	"errors"
	"strings"
	"testing"
	"testing/fstest"
)

const validDeception = `{
  "schema_version": 4,
  "id": "sample",
  "title": "Sample",
  "summary": "A sample.",
  "techniques": ["T1021.004"],
  "files": [
    {"name": "config.ini", "format": "config", "file": "config.ini"},
    {"name": "Read me.txt", "format": "text", "file": "Read me.txt"}
  ],
  "guide": "guide.md"
}`

// Paths in the catalog of validFiles.
const (
	sampleJSON  = "deceptions/sample/deception.json"
	guidePath   = "deceptions/sample/guide.md"
	configFile  = "deceptions/sample/files/config.ini"
	noteFile    = "deceptions/sample/files/Read me.txt"
	filesPrefix = "deceptions/sample/files/"
)

func mapFile(content string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(content)} }

// validFiles returns a catalog with one valid deception, sample, and a second
// one, second, that has the same content. Tests break sample.
func validFiles() fstest.MapFS {
	fsys := fstest.MapFS{}
	for _, id := range []string{"sample", "second"} {
		dir := "deceptions/" + id + "/"
		fsys[dir+"deception.json"] = mapFile(strings.Replace(validDeception, `"id": "sample"`, `"id": "`+id+`"`, 1))
		fsys[dir+"guide.md"] = mapFile("Place `config.ini`, with Honeytoken-Domain as the host.\n")
		fsys[dir+"files/config.ini"] = mapFile("host=Honeytoken-Domain\nuser=svc-backup\npassword=example\n")
		fsys[dir+"files/Read me.txt"] = mapFile("Call the service desk, extension 4711.\n")
	}
	return fsys
}

// edit replaces old by replacement in the file name of the catalog, which
// must contain it.
func edit(t *testing.T, name, old, replacement string) func(fstest.MapFS) {
	t.Helper()
	return func(fsys fstest.MapFS) {
		s := string(fsys[name].Data)
		if !strings.Contains(s, old) {
			t.Fatalf("%s does not contain %q", name, old)
		}
		fsys[name] = mapFile(strings.Replace(s, old, replacement, 1))
	}
}

// set sets the file name to content, empty or not.
func set(name, content string) func(fstest.MapFS) {
	return func(fsys fstest.MapFS) { fsys[name] = mapFile(content) }
}

// file sets the file name, or removes it for an empty content.
func file(name, content string) func(fstest.MapFS) {
	return func(fsys fstest.MapFS) {
		if content == "" {
			delete(fsys, name)
			return
		}
		fsys[name] = mapFile(content)
	}
}

func TestLoad_ReadsAValidCatalog(t *testing.T) {
	t.Parallel()

	c, err := Load(validFiles())
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	ds := c.Deceptions()
	if len(ds) != 2 || ds[0].ID != "sample" || ds[1].ID != "second" {
		t.Fatalf("Deceptions() = %v, want sample and second in order", ds)
	}
	d, ok := c.Lookup("second")
	if !ok || d.ID != "second" {
		t.Fatalf("Lookup(second) = %v, %v", d, ok)
	}
	if _, ok := c.Lookup("missing"); ok {
		t.Error("Lookup(missing) found a deception")
	}

	d, _ = c.Lookup("sample")
	if d.Title != "Sample" || d.Summary != "A sample." || len(d.Techniques) != 1 || d.Techniques[0] != "T1021.004" {
		t.Errorf("Lookup(sample) = %+v", d)
	}
	f, ok := d.File("config.ini")
	if !ok || f.Format != FormatConfig || !strings.Contains(string(f.Content), "svc-backup") {
		t.Errorf("File(config.ini) = %+v, %v", f, ok)
	}
	if _, ok := d.File("missing"); ok {
		t.Error("File(missing) found a file")
	}
	if !strings.Contains(d.Guide, "Honeytoken-Domain") {
		t.Errorf("Guide = %v", d.Guide)
	}
}

// The files of a deception are static: the loader stores them as they are, with
// their line endings, and renders nothing.
func TestLoad_KeepsFilesAsTheyAre(t *testing.T) {
	t.Parallel()

	fsys := validFiles()
	fsys[configFile] = mapFile("host=Honeytoken-Domain\r\nname={{.Persona.Name}}\r\n")
	c, err := Load(fsys)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := c.Lookup("sample")
	f, _ := d.File("config.ini")
	if got, want := string(f.Content), "host=Honeytoken-Domain\r\nname={{.Persona.Name}}\r\n"; got != want {
		t.Errorf("content = %q, want %q", got, want)
	}
}

// The placeholders stand where the administrator enters a honeytoken, so they
// are the one place where the words of the markers are allowed.
func TestLoad_AllowsThePlaceholdersInFilesAndMarkersInGuides(t *testing.T) {
	t.Parallel()

	fsys := validFiles()
	fsys[configFile] = mapFile("a=Honeytoken-Domain\nb=Honeytoken-URL\n")
	fsys[guidePath] = mapFile("This honeytoken is part of a deception that Nyktus created, with Honeytoken-Domain.\n")
	if _, err := Load(fsys); err != nil {
		t.Errorf("Load() error = %v, want the placeholders and the markers in the guide accepted", err)
	}

	// Where a kind has several honeytokens, every placeholder names its
	// honeytoken.
	several := validFiles()
	several[configFile] = mapFile("a=Honeytoken-Domain-Gateway\nb=Honeytoken-Domain-Link\nc=Honeytoken-URL\n")
	several[guidePath] = mapFile("Place `config.ini` with Honeytoken-Domain-Gateway and Honeytoken-Domain-Link.\n")
	if _, err := Load(several); err != nil {
		t.Errorf("Load() error = %v, want the placeholders with the names of their honeytokens accepted", err)
	}
}

func TestLoad_RejectsInvalidDeceptions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(fstest.MapFS)
		want   string
	}{
		{"unknown member", edit(t, sampleJSON, `"title": "Sample",`, `"title": "Sample", "persona": [],`), "unknown field"},
		{"data after the definition", edit(t, sampleJSON, `"guide": "guide.md"
}`, `"guide": "guide.md"
} {}`), "unexpected data"},
		{"older schema", edit(t, sampleJSON, `"schema_version": 4`, `"schema_version": 3`), "schema version 3"},
		{"identifier differs from the directory", edit(t, sampleJSON, `"id": "sample"`, `"id": "other"`), "differs from the name"},
		{"title empty", edit(t, sampleJSON, `"title": "Sample"`, `"title": ""`), "title"},
		{"unknown technique", edit(t, sampleJSON, `["T1021.004"]`, `["T0000"]`), "techniques"},
		{"no technique", edit(t, sampleJSON, `["T1021.004"]`, `[]`), "techniques"},
		{"file with a path as its name", edit(t, sampleJSON, `"name": "config.ini"`, `"name": "../config.ini"`), "name that every system accepts"},
		{"file named like a device of Windows", edit(t, sampleJSON, `"name": "config.ini"`, `"name": "Aux.txt"`), "name that every system accepts"},
		{"file named after a device of Windows without an extension", edit(t, sampleJSON, `"name": "config.ini"`, `"name": "NUL"`), "name that every system accepts"},
		{"file with a leading dot", edit(t, sampleJSON, `"name": "config.ini"`, `"name": ".env"`), "name that every system accepts"},
		{"file with an unknown format", edit(t, sampleJSON, `"format": "config"`, `"format": "binary"`), "known format"},
		{"two files with the same name apart from case", edit(t, sampleJSON, `"name": "Read me.txt"`, `"name": "CONFIG.ini"`), "used twice"},
		{"file that is missing", file(configFile, ""), "missing"},
		{"file that nothing lists", file(filesPrefix+"extra.txt", "x\n"), "not referenced"},
		{"files in a directory that the definition does not list", edit(t, sampleJSON, `"files": [
    {"name": "config.ini", "format": "config", "file": "config.ini"},
    {"name": "Read me.txt", "format": "text", "file": "Read me.txt"}
  ],`, `"files": [],`), "not referenced"},
		{"files listed without a directory", func(fsys fstest.MapFS) {
			file(configFile, "")(fsys)
			file(noteFile, "")(fsys)
		}, "missing"},
		{"empty file", set(configFile, ""), "want 1 to"},
		{"file that is not UTF-8", file(configFile, "host=\xff\n"), "UTF-8"},
		{"file with a NUL", file(configFile, "host=a\x00b\n"), "U+0000"},
		{"file with an escape sequence", file(configFile, "host=\x1b[31m\n"), "U+001B"},
		{"file with a byte order mark", file(configFile, "\xef\xbb\xbfhost=a\n"), "byte order mark"},
		{"file larger than the limit", file(configFile, strings.Repeat("a", MaxFileBytes+1)), "larger than"},
		{"file with a product name", edit(t, configFile, "svc-backup", "nyktus"), `"nyktus"`},
		{"file with the word honeytoken", edit(t, configFile, "svc-backup", "honeytoken"), `"honeytoken"`},
		{"file with the word decoy", edit(t, configFile, "svc-backup", "Decoy"), `"decoy"`},
		{"file with a license notice", edit(t, configFile, "svc-backup", "CC BY 4.0"), "cc by"},
		{"file with the identifier of the deception", edit(t, configFile, "svc-backup", "sample"), `"sample"`},
		{"file named after a marker", edit(t, sampleJSON, `"name": "Read me.txt"`, `"name": "canary.txt"`), "canary"},
		{"placeholder that is not a placeholder", edit(t, configFile, "svc-backup", "Honeytoken-Host"), `"honeytoken"`},
		{"placeholder of the lower case", edit(t, configFile, "svc-backup", "honeytoken-domain"), `"honeytoken"`},
		{"guide missing", file(guidePath, ""), "guide: the file guide.md is missing"},
		{"guide without a placeholder", set(guidePath, "Place `config.ini`.\n"), "detects nothing"},
		{"placeholder beside a named one in a file", edit(t, configFile, "svc-backup", "Honeytoken-Domain-Gateway"), "name every honeytoken"},
		{"placeholder beside a named one in the guide", set(guidePath, "Use Honeytoken-Domain and Honeytoken-Domain-Gateway.\n"), "name every honeytoken"},
		{"named placeholders of two kinds beside a bare one", edit(t, configFile, "svc-backup", "Honeytoken-URL-Link Honeytoken-URL"), "name every honeytoken"},
		{"guide that is not Markdown", edit(t, sampleJSON, `"guide": "guide.md"`, `"guide": "guide.txt"`), "not the name of a file"},
		{"guide empty", set(guidePath, ""), "want 1 to"},
		{"guide with a NUL", file(guidePath, "a\x00b"), "U+0000"},
		{"file that nothing lists next to the definition", file("deceptions/sample/notes.md", "x\n"), "not referenced"},
		{"not a regular file next to the definition", file("deceptions/sample/script.sh", "x"), "may hold"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fsys := validFiles()
			tt.mutate(fsys)
			_, err := Load(fsys)
			if !errors.Is(err, ErrInvalidDeception) {
				t.Fatalf("Load() error = %v, want ErrInvalidDeception", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Load() error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestLoad_RejectsAnInvalidCatalog(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		fsys   func() fstest.MapFS
		mutate func(fstest.MapFS)
		want   string
	}{
		{"no directory of deceptions", func() fstest.MapFS { return fstest.MapFS{} }, nil, "load catalog"},
		{"no deception", func() fstest.MapFS {
			return fstest.MapFS{"deceptions/.keep": mapFile("")}
		}, nil, "is not a directory"},
		{"a file between the deceptions", validFiles, file("deceptions/readme.md", "x"), "is not a directory"},
		{"identifier that is no identifier", validFiles, func(fsys fstest.MapFS) {
			fsys["deceptions/Bad_Name/deception.json"] = mapFile(strings.Replace(validDeception, `"sample"`, `"Bad_Name"`, 1))
		}, "not a valid identifier"},
		{"definition missing", validFiles, file("deceptions/second/deception.json", ""), "deception.json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fsys := tt.fsys()
			if tt.mutate != nil {
				tt.mutate(fsys)
			}
			_, err := Load(fsys)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Load() error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestFindMarker(t *testing.T) {
	t.Parallel()

	tests := []struct {
		text string
		want string
	}{
		{"host=Honeytoken-Domain", ""},
		{"host=Honeytoken-Domain-Database and Honeytoken-URL-Link", ""},
		{"host=honeytoken-Domain", "honeytoken"},
		{"a Honeytoken here", "honeytoken"},
		{"Generated By a tool", "generated by"},
		{"cc-by-sa", "cc-by"},
		{"gcc by default", ""},
		{"nothing", ""},
	}
	for _, tt := range tests {
		if got := findMarker(tt.text); got != tt.want {
			t.Errorf("findMarker(%q) = %q, want %q", tt.text, got, tt.want)
		}
	}
}
