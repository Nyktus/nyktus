// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"crypto/x509"
	"encoding/pem"
	"maps"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"nyktus.org/nyktus/internal/edge"
)

func collectorEnv() map[string]string {
	secret, _ := edge.NewSecret()
	return map[string]string{
		"NYKTUS_COLLECTOR_DATABASE_URL": "postgres://c@db/n",
		"NYKTUS_COLLECTOR_EDGES":        "dmz=https://edge.example.com:8443, dns-1=https://[2001:db8::5]/",
		"NYKTUS_COLLECTOR_EDGE_SECRET":  secret,
	}
}

func TestLoadServe_Collector(t *testing.T) {
	t.Parallel()

	env := collectorEnv()
	cfg, err := LoadServe(fakeSource{env: env}.source(), []Role{RoleCollector})
	if err != nil {
		t.Fatalf("LoadServe() error = %v", err)
	}
	want := []CollectorEdge{{"dmz", "https://edge.example.com:8443"}, {"dns-1", "https://[2001:db8::5]"}}
	c := cfg.Collector
	if !slices.Equal(c.Edges, want) || c.RootCAs != nil || c.DatabaseURL.Value() != "postgres://c@db/n" ||
		c.Secret.Value() != env["NYKTUS_COLLECTOR_EDGE_SECRET"] {
		t.Errorf("Collector = %+v, want the edges %v", c, want)
	}
	// The collector holds no key of the stored secrets.
	if cfg.EncryptionKeys != nil || cfg.Edge != nil {
		t.Error("the collector read settings of other roles")
	}
}

func TestLoadServe_CollectorRefuses(t *testing.T) {
	t.Parallel()

	var many []string
	for i := range maxCollectorEdges + 1 {
		many = append(many, "e"+strconv.Itoa(i)+"=https://10.0.0.1:"+strconv.Itoa(1000+i))
	}
	secret, _ := edge.NewSecret()
	type env = map[string]string
	edges := func(v string) env { return env{"NYKTUS_COLLECTOR_EDGES": v} }
	const form, address = "every entry has the form", "must consist of https://"
	tests := []struct {
		name  string
		set   env
		unset string
		want  string
	}{
		{"no database", nil, "NYKTUS_COLLECTOR_DATABASE_URL", "NYKTUS_COLLECTOR_DATABASE_URL_FILE is required"},
		{"no edges", nil, "NYKTUS_COLLECTOR_EDGES", "NYKTUS_COLLECTOR_EDGES is required"},
		{"no secret", nil, "NYKTUS_COLLECTOR_EDGE_SECRET", "NYKTUS_COLLECTOR_EDGE_SECRET_FILE is required"},
		{"too many edges", edges(strings.Join(many, ",")), "", "more than 32 edges"},
		{"no name", edges("https://edge.example.com"), "", form},
		{"an empty name", edges("=https://edge.example.com"), "", form},
		{"a name in upper case", edges("DMZ=https://edge.example.com"), "", form},
		{"a name with a hyphen at the end", edges("dmz-=https://edge.example.com"), "", form},
		{"a name of 64 characters", edges(strings.Repeat("a", 64) + "=https://edge.example.com"), "", form},
		{"plain text", edges("dmz=http://edge.example.com"), "", address},
		{"no scheme", edges("dmz=edge.example.com:8443"), "", address},
		{"no host", edges("dmz=https://:8443"), "", address},
		{"a bad host", edges("dmz=https://edge_1.example.com"), "", address},
		{"credentials", edges("dmz=https://u:s3cret@edge.example.com"), "", address},
		{"a path", edges("dmz=https://edge.example.com/v1"), "", address},
		{"a query", edges("dmz=https://edge.example.com?a=1"), "", address},
		{"an empty query", edges("dmz=https://edge.example.com?"), "", address},
		{"a fragment", edges("dmz=https://edge.example.com#"), "", address},
		{"port 0", edges("dmz=https://edge.example.com:0"), "", address},
		{"a port too large", edges("dmz=https://edge.example.com:65536"), "", address},
		{"one name twice", edges("dmz=https://a.example.com,dmz=https://b.example.com"), "", `"dmz" is named twice`},
		{"one address twice", edges("a=https://Edge.example.com.,b=https://edge.example.com:443/"), "", "recorded twice"},
		{"one IP address in two spellings", edges("a=https://[2001:db8::1]:1,b=https://[2001:DB8:0::1]:1"), "", "recorded twice"},
		{"one IPv4 address as mapped", edges("a=https://10.0.0.1:1,b=https://[::ffff:10.0.0.1]:1"), "", "recorded twice"},
		{"a short secret", env{"NYKTUS_COLLECTOR_EDGE_SECRET": secret[:42]}, "", "must be the secret"},
		{"a long secret", env{"NYKTUS_COLLECTOR_EDGE_SECRET": secret + "AA"}, "", "must be the secret"},
		{"a line break within", env{"NYKTUS_COLLECTOR_EDGE_SECRET": secret[:20] + "\n" + secret[20:]}, "", "must be the secret"},
		{"a line break for a character", env{"NYKTUS_COLLECTOR_EDGE_SECRET": secret[:20] + "\n" + secret[21:]}, "", "must be the secret"},
		{"not base64url", env{"NYKTUS_COLLECTOR_EDGE_SECRET": secret[:42] + "+"}, "", "must be the secret"},
		{"the hash for the secret", env{"NYKTUS_COLLECTOR_EDGE_SECRET": strings.Repeat("a", 64)}, "", "must be the secret"},
	}
	for _, tt := range tests {
		e := collectorEnv()
		maps.Copy(e, tt.set)
		delete(e, tt.unset)
		_, err := LoadServe(fakeSource{env: e}.source(), []Role{RoleCollector})
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error = %v, want %q", tt.name, err, tt.want)
		}
		if err != nil && (strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), secret[:20])) {
			t.Errorf("%s: the error repeats a secret: %v", tt.name, err)
		}
	}
}

// The certificates of a CA file replace those of the system, so a file without
// one would trust nothing and is refused at start.
func TestLoadServe_CollectorCAFile(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	env := collectorEnv()
	env["NYKTUS_COLLECTOR_CA_FILE"] = "/certs/ca.pem"
	load := func(files map[string]string) (Serve, error) {
		return LoadServe(fakeSource{env: env, files: files}.source(), []Role{RoleCollector})
	}

	cfg, err := load(map[string]string{"/certs/ca.pem": ca})
	want := x509.NewCertPool()
	want.AddCert(srv.Certificate())
	if err != nil || !want.Equal(cfg.Collector.RootCAs) {
		t.Errorf("LoadServe() error = %v, want the certificate of the file only", err)
	}
	for name, files := range map[string]map[string]string{
		"no file":        nil,
		"no certificate": {"/certs/ca.pem": "not a certificate"},
		"an empty file":  {"/certs/ca.pem": ""},
	} {
		if _, err := load(files); err == nil || !strings.Contains(err.Error(), "NYKTUS_COLLECTOR_CA_FILE") {
			t.Errorf("%s: error = %v, want one that names the setting", name, err)
		}
	}
}
