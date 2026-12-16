// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package catalog_test

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"nyktus.org/nyktus/internal/catalog"
)

// The outline that every guide follows, in the order of its sections. A
// section "Removing" stands between "Testing" and "Limits" where a deception
// leaves traces in the system that the administrator has to clean up. Every
// guide has the same sections, so that a reader, and a tool that reads a guide
// by section, finds the same thing in each.
var outline = []string{"Story", "Setup", "Testing", "Limits"}

const removing = "Removing"

// maxGuideLines is the length of a guide in lines, by group. The groups are
// recipes with many commands (the directory), guides with a setup for each of
// several variants, such as one for each database, and everything else. A
// limit stands just above the longest guide of its group, so that a guide that
// grows has to say why.
var maxGuideLines = map[string]int{"other": 55, "variants": 60, "directory": 125}

// variants are the deceptions whose setup has a section of level 3 for each
// variant of the story.
var variants = map[string]bool{"database-backup-beacon": true, "word-document": true}

// guideGroup tells which limit holds for a deception, and whether its setup
// has sections of level 3, which every group but the rest has.
func guideGroup(d catalog.Deception) string {
	switch {
	case strings.HasPrefix(d.ID, "ad-"):
		return "directory"
	case variants[d.ID]:
		return "variants"
	default:
		return "other"
	}
}

type heading struct {
	level int
	text  string
}

var (
	headingLine = regexp.MustCompile(`^(#{1,6})[ \t]+(.*?)[ \t]*$`)
	fenced      = regexp.MustCompile("(?s)```.*?```")
	inlineCode  = regexp.MustCompile("`[^`\n]+`")
)

// isFence tells whether a line opens or closes a code block, also one that is
// indented below an item of a list.
func isFence(line string) bool { return strings.HasPrefix(strings.TrimSpace(line), "```") }

// headings returns the headings of a Markdown text outside its code blocks.
func headings(md string) []heading {
	var hs []heading
	inFence := false
	for _, line := range strings.Split(md, "\n") {
		if isFence(line) {
			inFence = !inFence
			continue
		}
		if m := headingLine.FindStringSubmatch(line); !inFence && m != nil {
			hs = append(hs, heading{len(m[1]), m[2]})
		}
	}
	return hs
}

// prose returns the text of a guide without its code, which is not translated.
func prose(md string) string {
	return inlineCode.ReplaceAllString(fenced.ReplaceAllString(md, ""), "")
}

func lineCount(md string) int {
	return strings.Count(strings.TrimRight(md, "\n"), "\n") + 1
}

// outlineProblem returns what is wrong with the headings of a guide, or "".
func outlineProblem(md string, allowSteps bool) string {
	want := slices.Clone(outline)
	hs := headings(md)
	var h2 []string
	seen := map[string]bool{}
	section := ""
	for _, h := range hs {
		if seen[h.text] {
			return fmt.Sprintf("the heading %q stands twice", h.text)
		}
		seen[h.text] = true
		switch h.level {
		case 2:
			h2 = append(h2, h.text)
			section = h.text
		case 3:
			if !allowSteps || section != want[1] {
				return fmt.Sprintf("the heading %q is a step of a section other than %q, or of a guide that has no steps", h.text, want[1])
			}
		default:
			return fmt.Sprintf("the heading %q has level %d, want 2 or 3", h.text, h.level)
		}
	}
	// "Removing" is optional, between "Testing" and "Limits".
	if slices.Contains(h2, removing) {
		want = slices.Insert(want, 3, removing)
	}
	if !slices.Equal(h2, want) {
		return fmt.Sprintf("the sections are %q, want %q", h2, want)
	}
	return ""
}

func TestEmbeddedCatalog_GuidesFollowTheOutline(t *testing.T) {
	t.Parallel()

	for _, d := range load(t).Deceptions() {
		if p := outlineProblem(d.Guide, guideGroup(d) != "other"); p != "" {
			t.Errorf("%s: %s", d.ID, p)
		}
	}
}

func TestOutlineProblem_RejectsWhatBreaksTheOutline(t *testing.T) {
	t.Parallel()

	const ok = "## Story\n\na\n\n## Setup\n\n1. b\n\n## Testing\n\nc\n\n## Limits\n\n- d\n"
	steps := strings.Replace(ok, "1. b", "### Step\n\n1. b", 1)
	tests := []struct {
		name  string
		md    string
		steps bool
		bad   bool
	}{
		{"the outline", ok, false, false},
		{"with a section Removing", strings.Replace(ok, "## Limits", "## Removing\n\ne\n\n## Limits", 1), false, false},
		{"a title of level 1", "# Title\n\n" + ok, false, true},
		{"a missing section", strings.Replace(ok, "## Testing\n\nc\n\n", "", 1), false, true},
		{"sections in another order", strings.Replace(strings.Replace(ok, "Limits", "X", 1), "Testing", "Limits", 1), false, true},
		{"a section for each file", strings.Replace(ok, "## Limits", "## Testing\n\nc\n\n## Limits", 1), false, true},
		{"a step where a guide has none", steps, false, true},
		{"a step in a recipe", steps, true, false},
		{"a step in the wrong section", strings.Replace(ok, "c\n", "### Step\n\nc\n", 1), true, true},
		{"a heading in a code block", ok + "\n```\n# comment\n```\n", false, false},
	}
	for _, tt := range tests {
		if got := outlineProblem(tt.md, tt.steps); (got != "") != tt.bad {
			t.Errorf("%s: outlineProblem = %q, want a problem: %v", tt.name, got, tt.bad)
		}
	}
}

func TestEmbeddedCatalog_GuidesStayShort(t *testing.T) {
	t.Parallel()

	for _, d := range load(t).Deceptions() {
		limit := maxGuideLines[guideGroup(d)]
		if n := lineCount(d.Guide); n > limit {
			t.Errorf("%s: the guide has %d lines, want at most %d for %s", d.ID, n, limit, guideGroup(d))
		}
	}
}

// placeholderWord finds a word that looks like a placeholder, to see one that
// is spelled in a way the catalog does not read.
var placeholderWord = regexp.MustCompile(`Honeytoken-[A-Za-z0-9-]*`)

// standardWord finds a placeholder of the catalog in prose, where it does not
// belong. A compound such as "Honeytoken-Name" is no placeholder.
var standardWord = regexp.MustCompile(`Honeytoken-(?:Domain|URL)\b`)

// namedPlaceholder is a placeholder that names its honeytoken, such as
// Honeytoken-Domain-Server.
var namedPlaceholder = regexp.MustCompile(`Honeytoken-(?:Domain|URL)-[A-Z][A-Za-z0-9]{0,31}`)

// standardPlaceholder is the whole word of a placeholder that the catalog reads.
var standardPlaceholder = regexp.MustCompile(`^Honeytoken-(?:Domain|URL)(?:-[A-Z][A-Za-z0-9]{0,31})?$`)

// placeholderProblem returns what is wrong with the placeholders in a guide, or
// "". A placeholder stands in code, so that it is read as one. Every named
// placeholder that the files of the deception hold stands in the guide: it is
// what says which honeytoken belongs to which placeholder.
func placeholderProblem(guide string, d catalog.Deception) string {
	if w := standardWord.FindString(prose(guide)); w != "" {
		return fmt.Sprintf("the placeholder %s stands outside code", w)
	}
	for _, code := range append(fenced.FindAllString(guide, -1), inlineCode.FindAllString(guide, -1)...) {
		for _, w := range placeholderWord.FindAllString(code, -1) {
			if !standardPlaceholder.MatchString(w) {
				return w + " is no placeholder of the catalog"
			}
		}
	}
	for _, f := range d.Files {
		for _, w := range namedPlaceholder.FindAllString(string(f.Content), -1) {
			if !strings.Contains(guide, w) {
				return fmt.Sprintf("the file %s holds %s, which the guide does not name", f.Name, w)
			}
		}
	}
	return ""
}

func TestEmbeddedCatalog_GuidesTellWhichPlaceholderBelongsToWhichHoneytoken(t *testing.T) {
	t.Parallel()

	for _, d := range load(t).Deceptions() {
		if p := placeholderProblem(d.Guide, d); p != "" {
			t.Errorf("%s: %s", d.ID, p)
		}
	}
}

func TestPlaceholderProblem_RejectsWhatBreaksThePromise(t *testing.T) {
	t.Parallel()

	one := catalog.Deception{Files: []catalog.File{{Name: "a", Content: []byte("host Honeytoken-Domain")}}}
	two := catalog.Deception{Files: []catalog.File{{Name: "a", Content: []byte("host Honeytoken-Domain-Gateway")}}}
	tests := []struct {
		name  string
		guide string
		d     catalog.Deception
		bad   bool
	}{
		{"a placeholder in code", "Replace `Honeytoken-Domain`.", one, false},
		{"a placeholder in prose", "Replace Honeytoken-Domain.", one, true},
		{"a compound is no placeholder", "The Honeytoken-Name and the Honeytoken-Type.", one, false},
		{"a misspelled placeholder", "Replace `Honeytoken-domain`.", one, true},
		{"an unknown kind", "Replace `Honeytoken-Host`.", one, true},
		{"the placeholder of a file named", "`Honeytoken-Domain-Gateway`: \"Gateway\"", two, false},
		{"a file placeholder that the guide leaves out", "\"Gateway\"", two, true},
	}
	for _, tt := range tests {
		if got := placeholderProblem(tt.guide, tt.d); (got != "") != tt.bad {
			t.Errorf("%s: placeholderProblem = %q, want a problem: %v", tt.name, got, tt.bad)
		}
	}
}

// section returns the text of the section with a heading of level 2, or "".
func section(md, title string) string {
	var out []string
	in, inFence := false, false
	for _, line := range strings.Split(md, "\n") {
		if isFence(line) {
			inFence = !inFence
		}
		if m := headingLine.FindStringSubmatch(line); !inFence && m != nil && len(m[1]) == 2 {
			in = m[2] == title
			continue
		}
		if in {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

var (
	lookupCommand  = regexp.MustCompile(`nslookup +Honeytoken-Domain`)
	requestCommand = regexp.MustCompile(`curl\b[^\n]*Honeytoken-URL`)
)

// testCommandProblem returns what is missing in the test of a guide, or "": a
// command for each kind of honeytoken whose placeholder the guide or a file of
// the deception holds, which the administrator runs with the placeholder
// replaced by the value of the honeytoken. The recipes of the directory test
// with a real call instead.
func testCommandProblem(text string, d catalog.Deception) string {
	texts := []string{d.Guide}
	for _, f := range d.Files {
		texts = append(texts, string(f.Content))
	}
	all := strings.Join(texts, "\n")
	for _, kind := range []struct {
		placeholder string
		command     *regexp.Regexp
		name        string
	}{{"Honeytoken-Domain", lookupCommand, "nslookup"}, {"Honeytoken-URL", requestCommand, "curl"}} {
		if strings.Contains(all, kind.placeholder) && !kind.command.MatchString(text) {
			return fmt.Sprintf("the test does not run %s with a placeholder of %s", kind.name, kind.placeholder)
		}
	}
	return ""
}

func TestEmbeddedCatalog_GuidesTestEachKindOfHoneytokenWithACommand(t *testing.T) {
	t.Parallel()

	for _, d := range load(t).Deceptions() {
		if guideGroup(d) == "directory" {
			continue
		}
		if p := testCommandProblem(section(d.Guide, outline[2]), d); p != "" {
			t.Errorf("%s: %s", d.ID, p)
		}
	}
}

func TestTestCommandProblem_RejectsATestWithoutACommand(t *testing.T) {
	t.Parallel()

	d := catalog.Deception{Files: []catalog.File{{Name: "a", Content: []byte("Honeytoken-Domain-A Honeytoken-URL-B")}}}
	if p := testCommandProblem("Run `nslookup Honeytoken-Domain-A` and `curl https://Honeytoken-URL-B/`.", d); p != "" {
		t.Errorf("testCommandProblem(both commands) = %q", p)
	}
	for _, text := range []string{"Run `nslookup Honeytoken-Domain-A`.", "Run `curl Honeytoken-URL-B`.", "Open it.", "Do not run curl or nslookup.", "Run `nslookup X` and `curl Y`."} {
		if testCommandProblem(text, d) == "" {
			t.Errorf("testCommandProblem(%q) passes", text)
		}
	}
	md := "## Setup\n\ncurl\n\n## Testing\n\n1. Step\n\n   ```\n## not a heading\n   ```\nnslookup\n\n## Limits\n\nx\n"
	if got := section(md, "Testing"); !strings.Contains(got, "nslookup") || strings.Contains(got, "curl") || strings.Contains(got, "Limits") {
		t.Errorf("section(Testing) = %q", got)
	}
}

var (
	nestedItem = regexp.MustCompile(`^\s+(?:[-*+]|\d+[.)])\s`)
	tableRow   = regexp.MustCompile(`^\s*\|`)
)

// consoleProblem returns what the console would not show as written, or "":
// the reader of the console (web/src/markdown.ts) has no nested lists, which it
// runs into the text of the item, and no tables.
func consoleProblem(md string) string {
	inFence := false
	for _, line := range strings.Split(md, "\n") {
		if isFence(line) {
			inFence = !inFence
			continue
		}
		switch {
		case inFence:
		case nestedItem.MatchString(line):
			return "a list inside an item, which the console shows as running text: " + strings.TrimSpace(line)
		case tableRow.MatchString(line):
			return "a table, which the console does not show: " + strings.TrimSpace(line)
		}
	}
	return ""
}

func TestEmbeddedCatalog_GuidesUseOnlyWhatTheConsoleShows(t *testing.T) {
	t.Parallel()

	for _, d := range load(t).Deceptions() {
		if p := consoleProblem(d.Guide); p != "" {
			t.Errorf("%s: %s", d.ID, p)
		}
	}
}

func TestConsoleProblem_RejectsWhatTheConsoleDoesNotShow(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{"1. Step\n   - nested\n", "- a\n  - b\n", "1. Step\n   1. nested\n", "| a | b |\n|---|---|\n"} {
		if consoleProblem(bad) == "" {
			t.Errorf("consoleProblem(%q) passes", bad)
		}
	}
	for _, good := range []string{"1. Step\n\n   ```sh\n   - not a list\n   | not a table\n   ```\n\n- a\n- b\n", "Run `a | b`.\n"} {
		if p := consoleProblem(good); p != "" {
			t.Errorf("consoleProblem(%q) = %q", good, p)
		}
	}
}
