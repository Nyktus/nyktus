// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package deploy

import (
	"io/fs"
	"os"
	"regexp"
	"slices"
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

// The list of addresses without a limit can name every network, also 0.0.0.0/0
// and ::/0, without a warning of nginx: a "default" in the geo block is the same
// network as these two, and an address that the list does not name must still
// fall to the limit through the default of the map.
func TestTriggerProxy_ListOfUnlimitedAddressesCanNameEveryNetwork(t *testing.T) {
	t.Parallel()

	template := string(readFile(t, "compose/nginx/trigger.conf.template"))
	geo := regexp.MustCompile(`(?s)geo \$nyktus_unlimited \{(.*?)\}`).FindStringSubmatch(template)
	if geo == nil {
		t.Fatal("trigger.conf.template has no geo block for $nyktus_unlimited")
	}
	for line := range strings.Lines(geo[1]) {
		if strings.HasPrefix(strings.TrimSpace(line), "default") {
			t.Errorf("geo block of $nyktus_unlimited has %q, want no default", strings.TrimSpace(line))
		}
	}
	limited := regexp.MustCompile(`(?s)map \$nyktus_unlimited \$nyktus_trigger_client \{[^}]*\n\s*default\s+\$binary_remote_addr;`)
	if !limited.MatchString(template) {
		t.Error("map of $nyktus_unlimited does not limit an address that the list does not name by $binary_remote_addr")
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

// service returns the text of one service of a compose file: from its name at
// the first level to the next service or the next top-level key.
func service(t *testing.T, text, name string) string {
	t.Helper()
	_, rest, ok := strings.Cut(text, "\n  "+name+":\n")
	if !ok {
		t.Fatalf("no service %q", name)
	}
	if end := regexp.MustCompile(`\n(  \S|\S)`).FindStringIndex(rest); end != nil {
		rest = rest[:end[0]]
	}
	return rest
}

// The settings of the sign-in, the sessions and the alert networks reach the
// service that reads them, with an empty default that the server reads like a
// setting that is not set.
func TestComposeFile_PassesSignInSessionAndAlertSettings(t *testing.T) {
	t.Parallel()

	text := string(readFile(t, "compose/compose.yaml"))
	console := []string{
		"NYKTUS_OIDC_ISSUER", "NYKTUS_OIDC_CLIENT_ID", "NYKTUS_OIDC_CLIENT_SECRET",
		"NYKTUS_OIDC_CLIENT_SECRET_FILE", "NYKTUS_OIDC_SCOPES", "NYKTUS_OIDC_GROUPS_CLAIM",
		"NYKTUS_OIDC_ADMIN_GROUPS", "NYKTUS_OIDC_USER_GROUPS", "NYKTUS_OIDC_VIEWER_GROUPS",
		"NYKTUS_LOCAL_LOGIN", "NYKTUS_SESSION_IDLE_TIMEOUT", "NYKTUS_SESSION_MAX_AGE",
		"NYKTUS_ALERTING_ALLOWED_NETWORKS", "SSL_CERT_FILE",
	}
	tests := map[string][]string{
		"console": console,
		// The worker delivers the alerts, and checks the targets of channels
		// with the same list as the console does when a channel is created.
		//
		// Both also verify the certificate of a target with a CA of the
		// operator, so both get the file of that CA.
		"worker": {"NYKTUS_ALERTING_ALLOWED_NETWORKS", "SSL_CERT_FILE"},
	}
	for name, settings := range tests {
		block := service(t, text, name)
		for _, setting := range settings {
			if !strings.Contains(block, "\n      "+setting+": ${"+setting+":-}\n") {
				t.Errorf("service %s does not pass %s with an empty default", name, setting)
			}
		}
	}
	// Only these services read them.
	for _, name := range []string{"migrate", "trigger", "dns", "proxy", "trigger-proxy", "db"} {
		block := service(t, text, name)
		for _, setting := range console {
			if strings.Contains(block, setting) {
				t.Errorf("service %s passes %s, which it does not read", name, setting)
			}
		}
	}
}

// Every setting that .env.example names reaches a container through compose.yaml
// or through the file of the collector.
func TestEnvExample_NamesOnlySettingsThatAComposeFilePasses(t *testing.T) {
	t.Parallel()

	var texts []string
	for _, name := range []string{"compose/compose.yaml", "compose/collector.compose.yaml"} {
		texts = append(texts, string(readFile(t, name)))
	}
	for _, match := range setting.FindAllStringSubmatch(string(readFile(t, "compose/.env.example")), -1) {
		name := match[1]
		if !slices.ContainsFunc(texts, func(text string) bool { return strings.Contains(text, "${"+name) }) {
			t.Errorf(".env.example names %s, which no compose file reads", name)
		}
	}
}
