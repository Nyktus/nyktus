// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package honeypot_test

import (
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"nyktus.org/nyktus/internal/honeypot"
)

// goldenEntry is the entry that the sensor reads in its own tests. The sensor
// is a module of its own, so the two sides cannot import each other: this
// file is what they agree on.
const (
	goldenEntry     = "../../sensor/internal/config/testdata/console_entry.yaml"
	goldenSSHEntry  = "../../sensor/internal/config/testdata/console_entry_ssh.yaml"
	goldenMCPEntry  = "../../sensor/internal/config/testdata/console_entry_mcp.yaml"
	goldenTCPEntry  = "../../sensor/internal/config/testdata/console_entry_tcp.yaml"
	goldenSMTPEntry = "../../sensor/internal/config/testdata/console_entry_smtp.yaml"
	goldenFile      = "../../sensor/internal/config/testdata/console_file.yaml"
)

// The file that the console shows is one that the sensor reads in its own
// tests: the address of the trigger, the environment, the level of the log
// and the entry of the honeypot.
func TestCreated_SensorConfig_IsTheFileThatTheSensorReads(t *testing.T) {
	t.Parallel()

	want, err := os.ReadFile(goldenFile)
	if err != nil {
		t.Fatal(err)
	}
	c := honeypot.Created{
		Honeypot: honeypot.Honeypot{ID: "7d2a51c4-3b8e-4f0a-9c6d-1e2f3a4b5c6d", Service: honeypot.ServiceTelnet, Name: "Switch console", Notes: "rack 4"},
		Secret:   honeypot.Secret(strings.Repeat("A", 43)),
	}
	if got := c.SensorConfig("https://trigger.example.com"); got != string(want) {
		t.Errorf("SensorConfig() = %q, want the content of %s: %q", got, goldenFile, want)
	}
}

// The address of the trigger decides the environment: the sensor refuses http
// outside development, so a console in development, whose trigger speaks
// http, shows a file for development and every other console one for
// production. The level of the log is the default, for every service.
func TestCreated_SensorConfig_TakesTheEnvironmentFromTheAddressOfTheTrigger(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		triggerURL, wantURL, wantEnvironment string
	}{
		{"https://t.example.net", "https://t.example.net/", "production"},
		{"https://t.example.net:8443", "https://t.example.net:8443/", "production"},
		{"http://localhost:8081", "http://localhost:8081/", "development"},
	} {
		for _, service := range honeypot.Services {
			c := honeypot.Created{Honeypot: honeypot.Honeypot{ID: "7d2a51c4-3b8e-4f0a-9c6d-1e2f3a4b5c6d", Service: service}, Secret: "x"}
			var file struct {
				TriggerURL  string           `yaml:"trigger_url"`
				Environment string           `yaml:"environment"`
				LogLevel    string           `yaml:"log_level"`
				Honeypots   []map[string]any `yaml:"honeypots"`
			}
			if err := yaml.Unmarshal([]byte(c.SensorConfig(tt.triggerURL)), &file); err != nil {
				t.Fatalf("%s, %s: %v", tt.triggerURL, service, err)
			}
			if file.TriggerURL != tt.wantURL || file.Environment != tt.wantEnvironment || file.LogLevel != "info" ||
				len(file.Honeypots) != 1 || file.Honeypots[0]["service"] != string(service) {
				t.Errorf("%s, %s: file = %+v, want %s, %s, info and the entry of the honeypot", tt.triggerURL, service, file, tt.wantURL, tt.wantEnvironment)
			}
		}
	}
}

// The address of the trigger stays the value of its key, like every value of
// the entry.
func TestCreated_SensorConfig_QuotesTheAddressOfTheTrigger(t *testing.T) {
	t.Parallel()

	for _, v := range []string{"https://t.example.net\nlog_level: debug", "https://a\"b", "https://#x"} {
		c := honeypot.Created{Honeypot: honeypot.Honeypot{ID: "x", Service: honeypot.ServiceTelnet}, Secret: "x"}
		var file map[string]any
		if err := yaml.Unmarshal([]byte(c.SensorConfig(v)), &file); err != nil {
			t.Errorf("%q: %v", v, err)
			continue
		}
		if len(file) != 4 || file["trigger_url"] != v+"/" || file["log_level"] != "info" {
			t.Errorf("%q: file = %q, want the address as the value of trigger_url and nothing else changed", v, file)
		}
	}
}

func TestCreated_SensorConfig_IsTheEntryThatTheSensorReads(t *testing.T) {
	t.Parallel()

	want, err := os.ReadFile(goldenEntry)
	if err != nil {
		t.Fatal(err)
	}
	c := honeypot.Created{
		Honeypot: honeypot.Honeypot{ID: "7d2a51c4-3b8e-4f0a-9c6d-1e2f3a4b5c6d", Service: honeypot.ServiceTelnet, Name: "Switch console", Notes: "rack 4"},
		Secret:   honeypot.Secret(strings.Repeat("A", 43)),
	}
	if got := c.SensorEntry(); got != string(want) {
		t.Errorf("SensorEntry() = %q, want the content of %s: %q", got, goldenEntry, want)
	}
}

// The entry of an SSH honeypot names the file of its host key, which the sensor
// requires.
func TestCreated_SensorConfig_SSH_IsTheEntryThatTheSensorReads(t *testing.T) {
	t.Parallel()

	want, err := os.ReadFile(goldenSSHEntry)
	if err != nil {
		t.Fatal(err)
	}
	c := honeypot.Created{
		Honeypot: honeypot.Honeypot{ID: "7d2a51c4-3b8e-4f0a-9c6d-1e2f3a4b5c6d", Service: honeypot.ServiceSSH, Name: "Jump host"},
		Secret:   honeypot.Secret(strings.Repeat("A", 43)),
	}
	if got := c.SensorEntry(); got != string(want) {
		t.Errorf("SensorEntry() = %q, want the content of %s: %q", got, goldenSSHEntry, want)
	}
}

// The file of the host key of an SSH honeypot has the identifier in its name,
// and the identifier, like every value, stays a value of its entry.
func TestCreated_SensorConfig_SSH_NamesAKeyFileForEachHoneypot(t *testing.T) {
	t.Parallel()

	for _, id := range []string{"7d2a51c4-3b8e-4f0a-9c6d-1e2f3a4b5c6d", "a\nb: c", "\"quoted\"", "# comment", "x\r\n  host_key_file: \"/etc/shadow\""} {
		c := honeypot.Created{Honeypot: honeypot.Honeypot{ID: id, Service: honeypot.ServiceSSH}, Secret: "x"}
		var entries []map[string]string
		if err := yaml.Unmarshal([]byte(c.SensorEntry()), &entries); err != nil {
			t.Errorf("%q: %v", id, err)
			continue
		}
		if len(entries) != 1 || entries[0]["host_key_file"] != "ssh_host_key_"+id || entries[0]["id"] != id {
			t.Errorf("%q: entries = %q, want one entry with the key file named after the identifier", id, entries)
		}
	}
}

// The entry of PostgreSQL and LDAP honeypots is the one of Telnet with their
// service and usual port, which is what the sensor reads in its own tests.
func TestCreated_SensorConfig_PostgresAndLDAP_HaveTheFormOfTheTelnetEntry(t *testing.T) {
	t.Parallel()

	golden, err := os.ReadFile(goldenEntry)
	if err != nil {
		t.Fatal(err)
	}
	for service, port := range map[honeypot.Service]string{honeypot.ServicePostgres: ":5432", honeypot.ServiceLDAP: ":389"} {
		want := strings.NewReplacer(`"telnet"`, `"`+string(service)+`"`, `":23"`, `"`+port+`"`).Replace(string(golden))
		c := honeypot.Created{
			Honeypot: honeypot.Honeypot{ID: "7d2a51c4-3b8e-4f0a-9c6d-1e2f3a4b5c6d", Service: service},
			Secret:   honeypot.Secret(strings.Repeat("A", 43)),
		}
		if got := c.SensorEntry(); got != want {
			t.Errorf("%s: SensorEntry() = %q, want %q", service, got, want)
		}
	}
}

func TestCreated_SensorConfig_NamesTheUsualPortOfEveryService(t *testing.T) {
	t.Parallel()

	want := map[honeypot.Service]string{
		honeypot.ServiceSSH:      ":22",
		honeypot.ServiceTelnet:   ":23",
		honeypot.ServicePostgres: ":5432",
		honeypot.ServiceLDAP:     ":389",
		honeypot.ServiceMCP:      ":8080",
		honeypot.ServiceSMTP:     ":587",
	}
	for _, service := range honeypot.Services {
		if service == honeypot.ServiceTCP {
			// A port without a protocol has no usual port, see its own test.
			continue
		}
		if _, ok := want[service]; !ok {
			t.Fatalf("service %s is missing in the table of the test", service)
		}
		var entry []struct {
			Service string `yaml:"service"`
			Listen  string `yaml:"listen"`
		}
		c := honeypot.Created{Honeypot: honeypot.Honeypot{ID: "7d2a51c4-3b8e-4f0a-9c6d-1e2f3a4b5c6d", Service: service}, Secret: "x"}
		if err := yaml.Unmarshal([]byte(c.SensorEntry()), &entry); err != nil {
			t.Fatalf("%s: %v", service, err)
		}
		if len(entry) != 1 || entry[0].Service != string(service) || entry[0].Listen != want[service] {
			t.Errorf("%s: entry = %+v, want the service and the port %s", service, entry, want[service])
		}
	}
}

// Whatever the values are, they stay values of their own entry: none of them
// can end its line, start a comment or add a member.
func TestCreated_SensorConfig_QuotesEveryValue(t *testing.T) {
	t.Parallel()

	hostile := []string{
		"plain",
		"a: b",
		"a\nb: c",
		"\"quoted\"",
		"back\\slash",
		"- list",
		"# comment",
		"&anchor *alias !tag",
		"line\r\nbreak",
		"tab\tand\x00nul",
		"no",
		"123",
		"~",
		"\u00e4\u2028\u2029",
	}
	for _, v := range hostile {
		c := honeypot.Created{Honeypot: honeypot.Honeypot{ID: v, Service: honeypot.Service(v)}, Secret: honeypot.Secret(v)}
		var entries []map[string]string
		if err := yaml.Unmarshal([]byte(c.SensorEntry()), &entries); err != nil {
			t.Errorf("%q: %v", v, err)
			continue
		}
		if len(entries) != 1 || len(entries[0]) != 4 || entries[0]["id"] != v || entries[0]["service"] != v || entries[0]["secret"] != v {
			t.Errorf("%q: entries = %q, want one entry with the value in id, service and secret", v, entries)
		}
	}
}

// The entry of an MCP honeypot is a frame with empty values: anything filled in
// would be the same in every installation and identify the honeypot.
func TestCreated_SensorConfig_MCP_IsTheEntryThatTheSensorReads(t *testing.T) {
	t.Parallel()

	want, err := os.ReadFile(goldenMCPEntry)
	if err != nil {
		t.Fatal(err)
	}
	c := honeypot.Created{
		Honeypot: honeypot.Honeypot{ID: "7d2a51c4-3b8e-4f0a-9c6d-1e2f3a4b5c6d", Service: honeypot.ServiceMCP, Name: "Wiki", Notes: "rack 4"},
		Secret:   honeypot.Secret(strings.Repeat("A", 43)),
	}
	if got := c.SensorEntry(); got != string(want) {
		t.Errorf("SensorEntry() = %q, want the content of %s: %q", got, goldenMCPEntry, want)
	}
}

// The entry of a tcp honeypot has an empty address: a port that is the same in
// every installation would identify the honeypot, so the sensor refuses it until
// the operator has named the ports.
func TestCreated_SensorConfig_TCP_IsTheEntryThatTheSensorReads(t *testing.T) {
	t.Parallel()

	want, err := os.ReadFile(goldenTCPEntry)
	if err != nil {
		t.Fatal(err)
	}
	c := honeypot.Created{
		Honeypot: honeypot.Honeypot{ID: "7d2a51c4-3b8e-4f0a-9c6d-1e2f3a4b5c6d", Service: honeypot.ServiceTCP, Name: "Jump host", Notes: "rack 4"},
		Secret:   honeypot.Secret(strings.Repeat("A", 43)),
	}
	if got := c.SensorEntry(); got != string(want) {
		t.Errorf("SensorEntry() = %q, want the content of %s: %q", got, goldenTCPEntry, want)
	}
}

// The entry of an SMTP honeypot has an empty name, an empty mode of TLS and no
// certificate yet, which the sensor refuses until the operator has filled them
// in.
func TestCreated_SensorConfig_SMTP_IsTheEntryThatTheSensorReads(t *testing.T) {
	t.Parallel()

	want, err := os.ReadFile(goldenSMTPEntry)
	if err != nil {
		t.Fatal(err)
	}
	c := honeypot.Created{
		Honeypot: honeypot.Honeypot{ID: "7d2a51c4-3b8e-4f0a-9c6d-1e2f3a4b5c6d", Service: honeypot.ServiceSMTP, Name: "Mail relay", Notes: "rack 4"},
		Secret:   honeypot.Secret(strings.Repeat("A", 43)),
	}
	if got := c.SensorEntry(); got != string(want) {
		t.Errorf("SensorEntry() = %q, want the content of %s: %q", got, goldenSMTPEntry, want)
	}
}
