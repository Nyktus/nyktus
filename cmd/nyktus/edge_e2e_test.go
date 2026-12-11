// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/miekg/dns"

	"nyktus.org/nyktus/internal/edge"
	"nyktus.org/nyktus/internal/honeypot"
	"nyktus.org/nyktus/internal/platform/dbtest"
	"nyktus.org/nyktus/internal/platform/schematest"
	"nyktus.org/nyktus/internal/platform/secretbox/secretboxtest"
)

// buildBinary compiles the package pkg of the module in dir.
func buildBinary(t *testing.T, dir, pkg string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "binary")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", out, pkg) //nolint:gosec // G204: the arguments are constants and the output is a temporary directory of the test.
	cmd.Dir = dir
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", pkg, err, b)
	}
	return out
}

// process is a running binary with what it has written.
type process struct {
	name string
	cmd  *exec.Cmd
	done chan error

	mu     sync.Mutex
	output bytes.Buffer
}

// Write implements io.Writer for the output of the process.
func (p *process) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.output.Write(b)
}

func (p *process) log() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.output.String()
}

// start runs a binary with exactly the environment env.
func start(t *testing.T, name, bin string, env []string, args ...string) *process {
	t.Helper()
	p := &process{name: name, done: make(chan error, 1)}
	p.cmd = exec.CommandContext(t.Context(), bin, args...) //nolint:gosec // G204: bin is a binary that the test has built.
	p.cmd.Env = env
	p.cmd.Stdout, p.cmd.Stderr = p, p
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { p.done <- p.cmd.Wait() }()
	t.Cleanup(func() {
		_ = p.cmd.Process.Kill()
		if t.Failed() {
			t.Logf("log of the %s:\n%s", name, p.log())
		}
	})
	return p
}

// stop ends the process as an init system does and expects a clean exit.
func (p *process) stop(t *testing.T) {
	t.Helper()
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-p.done:
		if err != nil {
			t.Errorf("the %s ended with %v, want a clean exit", p.name, err)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("the %s did not stop", p.name)
	}
}

// eventually waits until check holds. The wait is for a state that other
// processes reach; it is bounded, and it orders nothing by its length.
func eventually(t *testing.T, what string, check func() bool) {
	t.Helper()
	deadline := time.After(30 * time.Second)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for !check() {
		select {
		case <-deadline:
			t.Fatalf("timeout waiting for %s", what)
		case <-tick.C:
		}
	}
}

// The installation of a perimeter network, each part a process of its own: an
// edge with the trigger and the DNS role and no setting of a database, the
// collector, which alone has one, and a sensor that reports to the edge. A
// request of a honeytoken, a query of one and a session at a honeypot become
// events with their jobs.
func TestEdgeAndCollector_EndToEnd(t *testing.T) { //nolint:paralleltest // It looks for free ports one after another, as other tests that do must not run beside it.
	// The database comes first: without one the test is skipped, and nothing
	// is built.
	ownerURL, consoleURL := schematest.Console(t)
	_, collectorURL := dbtest.Role(t, ownerURL, "collector", "IN ROLE "+pgx.Identifier{schematest.CollectorRole}.Sanitize())
	server := buildBinary(t, ".", ".")
	sensorBinary := buildBinary(t, "../../sensor", "./cmd/nyktus-sensor")

	owner := schematest.Open(t, ownerURL)
	console := honeypot.NewStore(schematest.Open(t, consoleURL), secretboxtest.Keyring(t))
	created, err := console.Create(t.Context(), honeypot.Spec{Service: honeypot.ServiceTelnet, Name: "Switch console", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	var requested, queried string
	const requestedValue, queriedValue = "aaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbb"
	for value, id := range map[string]*string{requestedValue: &requested, queriedValue: &queried} {
		if err := owner.QueryRow(t.Context(), `
INSERT INTO honeytokens (type, name, severity, trigger_value) VALUES ('web_url', 'h', 'medium', $1) RETURNING id`, value).Scan(id); err != nil {
			t.Fatal(err)
		}
	}

	secret, hash := edge.NewSecret()
	certFile, keyFile, _ := edgeCertificate(t)
	triggerAddr, dnsAddr, edgeAddr := freeAddr(t), freeAddr(t), freeAddr(t)
	edgeProcess := start(t, "edge", server, []string{
		"NYKTUS_TRIGGER_ADDR=" + triggerAddr,
		"NYKTUS_TRIGGER_DEFAULT_REDIRECT=https://www.example.com/",
		"NYKTUS_DNS_ADDR=" + dnsAddr,
		"NYKTUS_DNS_ZONES=t.example.com",
		"NYKTUS_DNS_NAMESERVERS=ns1.example.net",
		"NYKTUS_DNS_ANSWER_IPV4=203.0.113.5",
		"NYKTUS_EDGE_ADDR=" + edgeAddr,
		"NYKTUS_EDGE_TLS_CERT_FILE=" + certFile,
		"NYKTUS_EDGE_TLS_KEY_FILE=" + keyFile,
		"NYKTUS_EDGE_SECRET_HASH=" + hex.EncodeToString(hash[:]),
	}, "serve", "--roles=trigger,dns")
	eventually(t, "the edge to listen", func() bool {
		log := edgeProcess.log()
		return strings.Contains(log, "trigger: listening") && strings.Contains(log, "dns: listening") && strings.Contains(log, "edge: listening")
	})
	// The certificate of the test signs itself, so it is its own authority.
	collectorProcess := start(t, "collector", server, []string{
		"NYKTUS_COLLECTOR_DATABASE_URL=" + collectorURL,
		"NYKTUS_COLLECTOR_EDGES=dmz=https://" + edgeAddr,
		"NYKTUS_COLLECTOR_EDGE_SECRET=" + secret,
		"NYKTUS_COLLECTOR_CA_FILE=" + certFile,
	}, "serve", "--roles=collector")

	// The sensor is configured by the entry that the console shows, with a
	// port that is free; the address of the trigger is that of the edge.
	sensorAddr := freeAddr(t)
	file := created.SensorConfig("http://" + triggerAddr)
	const usual = `listen: ":23"`
	if !strings.Contains(file, usual) {
		t.Fatalf("file = %q, want the usual port", file)
	}
	configPath := filepath.Join(t.TempDir(), "sensor.yaml")
	if err := os.WriteFile(configPath, []byte(strings.Replace(file, usual, fmt.Sprintf("listen: %q", sensorAddr), 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	sensorProcess := start(t, "sensor", sensorBinary, []string{}, "run", "-config", configPath)
	// The heartbeat of the start takes the way through the edge.
	eventually(t, "the honeypot to be online", func() bool {
		got, err := console.Get(t.Context(), created.ID)
		return err == nil && got.Status == honeypot.StatusOnline
	})

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+triggerAddr+"/"+requestedValue, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = res.Body.Close()
	query := new(dns.Msg)
	query.SetQuestion(queriedValue+".t.example.com.", dns.TypeA)
	if _, _, err := (&dns.Client{Net: "tcp"}).ExchangeContext(ctx, query, dnsAddr); err != nil {
		t.Fatalf("DNS: %v", err)
	}
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", sensorAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	r := bufio.NewReader(conn)
	for _, step := range []struct{ prompt, answer string }{
		{"login: ", "mallory-typed-this"}, {"Password: ", "hunter2-typed-this"}, {"Login incorrect", ""},
	} {
		var got []byte
		for !bytes.HasSuffix(got, []byte(step.prompt)) {
			b, err := r.ReadByte()
			if err != nil {
				t.Fatalf("read until %q: %v (got %q)", step.prompt, err, got)
			}
			got = append(got, b)
		}
		if step.answer != "" {
			_, _ = io.WriteString(conn, step.answer+"\r\n")
		}
	}
	_ = conn.Close()

	for what, resource := range map[string]struct{ id, channel string }{
		"the request": {requested, "http"}, "the query": {queried, "dns"}, "the session": {created.ID, "sensor"},
	} {
		eventually(t, "the event of "+what+" with its job", func() bool {
			var channel string
			err := owner.QueryRow(t.Context(), `
SELECT e.channel FROM events e JOIN event_jobs j ON j.event_id = e.id WHERE e.resource_id = $1`, resource.id).Scan(&channel)
			return err == nil && channel == resource.channel
		})
	}
	var password string
	if err := owner.QueryRow(t.Context(), `SELECT password FROM event_attempts`).Scan(&password); err != nil || password != "hunter2-typed-this" {
		t.Errorf("password = %q, %v, want the one of the attempt", password, err)
	}

	sensorProcess.stop(t)
	// The collector still runs, so the edge hands over what is left.
	edgeProcess.stop(t)
	collectorProcess.stop(t)
	if log := edgeProcess.log(); strings.Contains(log, "entries lost") {
		t.Errorf("the edge lost entries when it stopped:\n%s", log)
	}
	for _, p := range []*process{edgeProcess, collectorProcess, sensorProcess} {
		for _, forbidden := range []string{secret, string(created.Secret), requestedValue, queriedValue, "mallory-typed-this", "hunter2"} {
			if strings.Contains(p.log(), forbidden) {
				t.Errorf("the log of the %s holds %q:\n%s", p.name, forbidden, p.log())
			}
		}
	}
}
