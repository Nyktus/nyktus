// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"strconv"
	"strings"
	"testing"

	"nyktus.org/nyktus/internal/edge"
)

func edgeEnv() map[string]string {
	hash := sha256.Sum256([]byte("collector"))
	return map[string]string{
		"NYKTUS_EDGE_ADDR":                "10.0.0.5:8443",
		"NYKTUS_EDGE_TLS_CERT_FILE":       "/certs/edge.pem",
		"NYKTUS_EDGE_TLS_KEY_FILE":        "/certs/edge.key",
		"NYKTUS_EDGE_SECRET_HASH":         hex.EncodeToString(hash[:]),
		"NYKTUS_TRIGGER_DEFAULT_REDIRECT": "https://www.example.com/",
		"NYKTUS_DNS_ZONES":                "t.example.com",
		"NYKTUS_DNS_NAMESERVERS":          "ns1.example.net",
		"NYKTUS_DNS_ANSWER_IPV4":          "203.0.113.5",
	}
}

func TestLoadServe_Edge(t *testing.T) {
	t.Parallel()

	cfg, err := LoadServe(fakeSource{env: edgeEnv()}.source(), []Role{RoleTrigger, RoleDNS})
	if err != nil {
		t.Fatalf("LoadServe() error = %v", err)
	}
	want := Edge{
		Addr: "10.0.0.5:8443", TLSCertFile: "/certs/edge.pem", TLSKeyFile: "/certs/edge.key",
		SecretHash: sha256.Sum256([]byte("collector")), BufferBytes: edge.DefaultBufferBytes,
	}
	if cfg.Edge == nil || *cfg.Edge != want {
		t.Errorf("Edge = %+v, want %+v", cfg.Edge, want)
	}
	if cfg.Trigger.DatabaseURL != "" || cfg.DNS.DatabaseURL != "" || cfg.EncryptionKeys != nil {
		t.Error("an edge read settings of a database")
	}
}

func TestLoadServe_EdgeBufferBytes(t *testing.T) {
	t.Parallel()

	for value, ok := range map[int]bool{
		edge.MinBufferBytes - 1: false, edge.MinBufferBytes: true,
		edge.MaxBufferBytes: true, edge.MaxBufferBytes + 1: false,
	} {
		env := edgeEnv()
		env["NYKTUS_EDGE_BUFFER_BYTES"] = strconv.Itoa(value)
		cfg, err := LoadServe(fakeSource{env: env}.source(), []Role{RoleTrigger})
		if (err == nil) != ok || (ok && cfg.Edge.BufferBytes != value) {
			t.Errorf("NYKTUS_EDGE_BUFFER_BYTES=%d: error = %v, want accepted %t", value, err, ok)
		}
	}
}

func TestLoadServe_EdgeRefuses(t *testing.T) {
	t.Parallel()

	both := []Role{RoleTrigger, RoleDNS}
	type env = map[string]string
	tests := []struct {
		name  string
		roles []Role
		set   env
		unset string
		want  string
	}{
		{"the console", []Role{RoleTrigger, RoleConsole}, nil, "", "the role console needs the database"},
		{"the worker", []Role{RoleTrigger, RoleWorker}, nil, "", "the role worker needs the database"},
		{"the collector", []Role{RoleTrigger, RoleCollector}, nil, "", "the role collector needs the database"},
		{"no role that records", []Role{RoleWorker}, nil, "", "neither the role trigger nor dns"},
		{"no certificate", both, nil, "NYKTUS_EDGE_TLS_CERT_FILE", "NYKTUS_EDGE_TLS_CERT_FILE and"},
		{"no key", both, nil, "NYKTUS_EDGE_TLS_KEY_FILE", "NYKTUS_EDGE_TLS_KEY_FILE are required"},
		{"no hash", both, nil, "NYKTUS_EDGE_SECRET_HASH", "NYKTUS_EDGE_SECRET_HASH or NYKTUS_EDGE_SECRET_HASH_FILE is required"},
		{"a short hash", both, env{"NYKTUS_EDGE_SECRET_HASH": strings.Repeat("a", 62)}, "", "NYKTUS_EDGE_SECRET_HASH: must be"},
		{"the secret for the hash", both, env{"NYKTUS_EDGE_SECRET_HASH": "s3cret-of-the-collector"}, "", "NYKTUS_EDGE_SECRET_HASH: must be"},
		{"an address without a port", both, env{"NYKTUS_EDGE_ADDR": "10.0.0.5"}, "", "NYKTUS_EDGE_ADDR"},
	}
	for _, tt := range tests {
		e := edgeEnv()
		maps.Copy(e, tt.set)
		delete(e, tt.unset)
		_, err := LoadServe(fakeSource{env: e}.source(), tt.roles)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error = %v, want %q", tt.name, err, tt.want)
		}
		if err != nil && strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: the error repeats the value: %v", tt.name, err)
		}
	}
}

// Each setting is listed here by itself, so that one that is dropped from the
// code fails.
func TestLoadServe_EdgeRefusesTheSecretsOfTheInside(t *testing.T) {
	t.Parallel()

	for _, setting := range []string{
		"NYKTUS_DATABASE_URL", "NYKTUS_CONSOLE_DATABASE_URL", "NYKTUS_TRIGGER_DATABASE_URL", "NYKTUS_DNS_DATABASE_URL",
		"NYKTUS_WORKER_DATABASE_URL", "NYKTUS_COLLECTOR_DATABASE_URL", "NYKTUS_ENCRYPTION_KEYS", "NYKTUS_COLLECTOR_EDGE_SECRET",
	} {
		for _, name := range []string{setting, setting + "_FILE"} {
			env := edgeEnv()
			env[name] = "s3cret"
			// Also for a role that does not run: the host holds it all the same.
			_, err := LoadServe(fakeSource{env: env}.source(), []Role{RoleTrigger})
			if err == nil || !strings.Contains(err.Error(), name+" is set, but must not reach") || strings.Contains(err.Error(), "s3cret") {
				t.Errorf("%s: error = %v", name, err)
			}
		}
	}
}

func TestLoadServe_EdgeSettingsWithoutItsAddress(t *testing.T) {
	t.Parallel()

	for _, name := range []string{
		"NYKTUS_EDGE_TLS_CERT_FILE", "NYKTUS_EDGE_TLS_KEY_FILE", "NYKTUS_EDGE_SECRET_HASH",
		"NYKTUS_EDGE_SECRET_HASH_FILE", "NYKTUS_EDGE_BUFFER_BYTES",
	} {
		env := map[string]string{
			"NYKTUS_TRIGGER_DATABASE_URL":     "postgres://t@db/n",
			"NYKTUS_TRIGGER_DEFAULT_REDIRECT": "https://www.example.com/",
			name:                              "1",
		}
		_, err := LoadServe(fakeSource{env: env}.source(), []Role{RoleTrigger})
		if err == nil || !strings.Contains(err.Error(), name+" is set, but NYKTUS_EDGE_ADDR is not") {
			t.Errorf("%s: error = %v", name, err)
		}
		// A process without the roles of an edge does not read them.
		env["NYKTUS_WORKER_DATABASE_URL"], env["NYKTUS_ENCRYPTION_KEYS"] = "postgres://w@db/n", testKeys
		env["NYKTUS_CONSOLE_URL"] = "https://nyktus.example.com"
		if _, err := LoadServe(fakeSource{env: env}.source(), []Role{RoleWorker}); err != nil {
			t.Errorf("%s with the worker only: error = %v", name, err)
		}
	}
}
