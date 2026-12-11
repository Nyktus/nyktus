// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package deploy

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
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

// A compose file that runs the proxy of the trigger mounts every file that its
// template reads, or nginx does not start there.
func TestComposeFiles_MountWhatTheProxyOfTheTriggerReads(t *testing.T) {
	t.Parallel()

	template := string(readFile(t, "compose/nginx/trigger.conf.template"))
	var needed []string
	for _, file := range []string{"trigger-unlimited.conf", "pixel.gif"} {
		if !strings.Contains(template, "/etc/nginx/"+file) {
			t.Errorf("trigger.conf.template does not read %s", file)
		}
		needed = append(needed, file)
	}
	compose := os.DirFS("compose")
	names, err := fs.Glob(compose, "*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	proxies := 0
	for _, name := range names {
		data, err := fs.ReadFile(compose, name)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), "templates/trigger.conf.template") {
			continue
		}
		proxies++
		for _, file := range needed {
			if !strings.Contains(string(data), "./nginx/"+file+":/etc/nginx/"+file+":ro") {
				t.Errorf("%s runs the proxy of the trigger without mounting %s", name, file)
			}
		}
	}
	if proxies < 2 {
		t.Errorf("%d compose files run the proxy of the trigger, want at least 2", proxies)
	}
}

// setting matches a line that sets one, also one that is commented out.
var setting = regexp.MustCompile(`(?m)^#?\s*(NYKTUS_[A-Z0-9_]+)=`)

// A setting that an example of the environment names must reach the container,
// or an operator who sets it changes nothing.
func TestEnvExamples_NameOnlySettingsThatTheirComposeFilePasses(t *testing.T) {
	t.Parallel()

	tests := []struct{ example, compose string }{
		{"compose/edge.env.example", "compose/edge.compose.yaml"},
		{"compose/.env.example", "compose/collector.compose.yaml"},
	}
	for _, tt := range tests {
		composeText := string(readFile(t, tt.compose))
		for _, match := range setting.FindAllStringSubmatch(string(readFile(t, tt.example)), -1) {
			name := match[1]
			// The other settings of .env.example belong to compose.yaml.
			if tt.compose == "compose/collector.compose.yaml" && !strings.HasPrefix(name, "NYKTUS_COLLECTOR_") && name != "NYKTUS_TRIGGER_SCALE" {
				continue
			}
			if !strings.Contains(composeText, "${"+name) {
				t.Errorf("%s names %s, which %s does not read", tt.example, name, tt.compose)
			}
		}
		// A container reads a setting by its own name.
		for _, match := range passed.FindAllStringSubmatch(composeText, -1) {
			if match[1] != match[2] {
				t.Errorf("%s hands %s to the container as %s", tt.compose, match[2], match[1])
			}
		}
	}
}

// passed matches the setting of a container that is filled from one of Compose.
var passed = regexp.MustCompile(`(?m)^\s+(NYKTUS_[A-Z0-9_]+): \$\{(NYKTUS_[A-Z0-9_]+)`)
