// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package catalog

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"

	"nyktus.org/nyktus/internal/honeytoken"
)

// SchemaVersion is the version of the format of a deception that this build
// reads.
const SchemaVersion = 4

// Deception is a guide for an administrator: the story that it tells and what
// it detects, the instructions to carry it out and example files. It is
// reading matter: nothing of it is rendered, created or stored, and the
// honeytokens and honeypots that its guide names are created as any other.
type Deception struct {
	// ID identifies the deception, such as "ssh-config". It is the name of
	// its directory.
	ID      string
	Title   string
	Summary string
	// Techniques are the ATT&CK techniques that a trigger of the deception
	// suggests. They are shown, never assigned to anything.
	Techniques []string
	Files      []File
	// Guide is the instruction in Markdown.
	Guide string
}

// File is an example file of a deception, static text that the administrator
// adapts and places.
type File struct {
	// Name is the name under which the file is downloaded.
	Name    string
	Format  Format
	Content []byte
}

// File returns the file name of the deception.
func (d Deception) File(name string) (File, bool) {
	i := slices.IndexFunc(d.Files, func(f File) bool { return f.Name == name })
	if i < 0 {
		return File{}, false
	}
	return d.Files[i], true
}

// deceptionDefinitionFile is the name of the file that describes a deception
// in its directory, and filesDir the directory of its example files.
const (
	deceptionDefinitionFile = "deception.json"
	filesDir                = "files"
)

// deceptionDefinition is the JSON of a deception.
type deceptionDefinition struct {
	SchemaVersion int       `json:"schema_version"`
	ID            string    `json:"id"`
	Title         string    `json:"title"`
	Summary       string    `json:"summary"`
	Techniques    []string  `json:"techniques"`
	Files         []fileDef `json:"files"`
	Guide         string    `json:"guide"`
}

type fileDef struct {
	Name   string `json:"name"`
	Format Format `json:"format"`
	File   string `json:"file"`
}

// ErrInvalidDeception means that a deception of the catalog is invalid.
var ErrInvalidDeception = errors.New("invalid deception")

// loadDeception reads and validates the deception in the directory dir of
// fsys.
func loadDeception(fsys fs.FS, dir string) (Deception, error) {
	fail := func(format string, args ...any) (Deception, error) {
		return Deception{}, fmt.Errorf("%w %s: %s", ErrInvalidDeception, dir, fmt.Sprintf(format, args...))
	}
	if !entryID.MatchString(dir) || len(dir) > maxIDLength {
		return fail("the name of the directory is not a valid identifier")
	}
	top, err := readDir(fsys, dir, true, func(name string) bool { return name == deceptionDefinitionFile || guideFile.MatchString(name) })
	if err != nil {
		return fail("%v", err)
	}
	raw, ok := top[deceptionDefinitionFile]
	if !ok {
		return fail("%s is missing", deceptionDefinitionFile)
	}
	var def deceptionDefinition
	if err := decodeStrict(raw, &def); err != nil {
		return fail("%s: %v", deceptionDefinitionFile, err)
	}
	if def.SchemaVersion != SchemaVersion {
		return fail("schema version %d is not supported, want %d", def.SchemaVersion, SchemaVersion)
	}
	if def.ID != dir {
		return fail("the identifier %q differs from the name of the directory", def.ID)
	}
	if err := def.validate(); err != nil {
		return fail("%v", err)
	}

	d := Deception{ID: def.ID, Title: def.Title, Summary: def.Summary, Techniques: def.Techniques}

	used := map[string]bool{deceptionDefinitionFile: true}
	src, ok := top[def.Guide]
	if !ok {
		return fail("guide: the file %s is missing", def.Guide)
	}
	used[def.Guide] = true
	if err := validContent(src); err != nil {
		return fail("guide: %v", err)
	}
	d.Guide = string(src)
	for _, name := range slices.Sorted(maps.Keys(top)) {
		if !used[name] {
			return fail("the file %s is not referenced", name)
		}
	}

	// The directory of the files may be missing: Git keeps no empty directory.
	// What it holds must be listed, and what is listed must be in it.
	var examples map[string][]byte
	if _, statErr := fs.Stat(fsys, path.Join(dir, filesDir)); !errors.Is(statErr, fs.ErrNotExist) {
		if examples, err = readDir(mustSub(fsys, dir), filesDir, false, fileName.MatchString); err != nil {
			return fail("%v", err)
		}
	}
	// Two names that differ only in case are the same file on Windows and
	// macOS, so downloads would replace each other.
	names := map[string]bool{}
	usedFiles := map[string]bool{}
	for _, f := range def.Files {
		if names[strings.ToLower(f.Name)] {
			return fail("file %s: the name is used twice", f.Name)
		}
		names[strings.ToLower(f.Name)] = true
		content, ok := examples[f.File]
		if !ok || usedFiles[f.File] {
			return fail("file %s: %s is missing in %s or used twice", f.Name, f.File, filesDir)
		}
		usedFiles[f.File] = true
		if err := validContent(content); err != nil {
			return fail("file %s: %v", f.Name, err)
		}
		if marker := findMarker(f.Name+"\n"+string(content), d.ID); marker != "" {
			return fail("file %s contains %q, which reveals what it is", f.Name, marker)
		}
		d.Files = append(d.Files, File{Name: f.Name, Format: f.Format, Content: content})
	}
	for _, name := range slices.Sorted(maps.Keys(examples)) {
		if !usedFiles[name] {
			return fail("the file %s/%s is not referenced", filesDir, name)
		}
	}
	if reason := placeholdersFit(d); reason != "" {
		return fail("%s", reason)
	}
	return d, nil
}

// placeholdersFit returns what is wrong with the placeholders of the guide and
// the files of d, or "". The guide names at least one: a deception detects
// only through a honeytoken, and its test runs a command with the placeholder.
// Of each kind, a deception names either the one placeholder without a suffix
// or only placeholders with one, such as Honeytoken-Domain-Database, so that
// no two honeytokens share a word.
func placeholdersFit(d Deception) string {
	if !placeholder.MatchString(d.Guide) {
		return "the guide names no placeholder of a honeytoken, so the deception detects nothing"
	}
	texts := []string{d.Guide}
	for _, f := range d.Files {
		texts = append(texts, string(f.Content))
	}
	bare, named := map[string]bool{}, map[string]string{}
	for _, text := range texts {
		for _, m := range placeholder.FindAllStringSubmatch(text, -1) {
			if m[2] == "" {
				bare[m[1]] = true
			} else {
				named[m[1]] = m[0]
			}
		}
	}
	for _, kind := range []string{"Domain", "URL"} {
		if bare[kind] && named[kind] != "" {
			return fmt.Sprintf("Honeytoken-%s stands beside %s: name every honeytoken of a kind, or none", kind, named[kind])
		}
	}
	return ""
}

// readDir reads the regular files of the directory dir of fsys, each at most
// MaxFileBytes. The directory holds nothing else but the entries that the
// function ok accepts by name, and the directory filesDir if skipFiles says
// that it is the directory of a deception.
func readDir(fsys fs.FS, dir string, skipFiles bool, ok func(name string) bool) (map[string][]byte, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	files := make(map[string][]byte, len(entries))
	for _, e := range entries {
		name := e.Name()
		if skipFiles && e.IsDir() && name == filesDir {
			continue
		}
		if !e.Type().IsRegular() || !ok(name) {
			return nil, fmt.Errorf("%s/%s is not a file that a deception may hold", dir, name)
		}
		info, err := e.Info()
		if err != nil {
			return nil, err
		}
		if info.Size() > MaxFileBytes {
			return nil, fmt.Errorf("%s is larger than %d bytes", name, MaxFileBytes)
		}
		b, err := fs.ReadFile(fsys, path.Join(dir, name))
		if err != nil {
			return nil, err
		}
		files[name] = b
	}
	return files, nil
}

func (def deceptionDefinition) validate() error {
	if err := validText(def.Title, maxTitleLength); err != nil {
		return fmt.Errorf("title: %w", err)
	}
	if err := validText(def.Summary, maxSummaryLength); err != nil {
		return fmt.Errorf("summary: %w", err)
	}
	if len(def.Techniques) == 0 || honeytoken.ValidateTechniques(def.Techniques) != nil {
		return errors.New("techniques: want at least one distinct technique of the selection of ATT&CK, tools/attackgen/selection.txt")
	}
	if len(def.Files) > maxFiles {
		return fmt.Errorf("want at most %d files", maxFiles)
	}
	for _, f := range def.Files {
		if !fileName.MatchString(f.Name) || !fileName.MatchString(f.File) || reservedName.MatchString(f.Name) || !f.Format.Valid() {
			return fmt.Errorf("file %q: want a name that every system accepts, a file in %s and a known format", f.Name, filesDir)
		}
	}
	if !guideFile.MatchString(def.Guide) {
		return fmt.Errorf("guide: %q is not the name of a file", def.Guide)
	}
	return nil
}
