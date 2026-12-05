// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package deploy

import (
	"io/fs"
	"os"
	"regexp"
	"testing"
)

var pinnedImage = regexp.MustCompile(`(?m)^\s*image:\s*([^\s$@]+)@(sha256:[0-9a-f]{64})`)

// The files of an installation run the same proxy and the same PostgreSQL. A
// pin that is raised in one of them only would leave the other host, such as an
// edge that the internet reaches, on the old image.
func TestComposeFiles_PinTheSameImages(t *testing.T) {
	t.Parallel()

	compose := os.DirFS("compose")
	names, err := fs.Glob(compose, "*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	digests := map[string]string{}
	files := map[string]int{}
	for _, name := range names {
		data, err := fs.ReadFile(compose, name)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, match := range pinnedImage.FindAllSubmatch(data, -1) {
			image, digest := string(match[1]), string(match[2])
			if want, ok := digests[image]; ok && digest != want {
				t.Errorf("%s pins %s to %s, another file to %s", name, image, digest, want)
			}
			digests[image] = digest
			if !seen[image] {
				seen[image] = true
				files[image]++
			}
		}
	}
	// Without these, the comparison above would compare nothing.
	for _, image := range []string{"nginx:stable-alpine", "postgres:16-alpine"} {
		if files[image] < 2 {
			t.Errorf("%s is pinned in %d files, want at least 2", image, files[image])
		}
	}
}
