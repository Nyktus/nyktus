// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"nyktus.org/nyktus/internal/edge"
)

// edgeCertificate writes a certificate for 127.0.0.1 and its key, and returns
// their names and the pool that trusts it.
func edgeCertificate(t *testing.T) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "edge.pem"), filepath.Join(dir, "edge.key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return certFile, keyFile, pool
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	_ = ln.Close()
	return ln.Addr().String()
}

// The trigger and the DNS role of an edge run without a database, record into
// one buffer and, when the process stops, wait for the collector to fetch it.
func TestRun_ServesAnEdge(t *testing.T) { //nolint:paralleltest // It looks for free ports one after another, as other tests that do must not run beside it.
	secret, hash := edge.NewSecret()
	certFile, keyFile, pool := edgeCertificate(t)
	triggerAddr, dnsAddr, edgeAddr := freeAddr(t), freeAddr(t), freeAddr(t)
	env := map[string]string{
		"NYKTUS_TRIGGER_ADDR":             triggerAddr,
		"NYKTUS_TRIGGER_DEFAULT_REDIRECT": "https://www.example.com/",
		"NYKTUS_DNS_ADDR":                 dnsAddr,
		"NYKTUS_DNS_ZONES":                "t.example.com",
		"NYKTUS_DNS_NAMESERVERS":          "ns1.example.net",
		"NYKTUS_DNS_ANSWER_IPV4":          "203.0.113.5",
		"NYKTUS_EDGE_ADDR":                edgeAddr,
		"NYKTUS_EDGE_TLS_CERT_FILE":       certFile,
		"NYKTUS_EDGE_TLS_KEY_FILE":        keyFile,
		"NYKTUS_EDGE_SECRET_HASH":         hex.EncodeToString(hash[:]),
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	serveCtx, stop := context.WithCancel(ctx)
	defer stop()
	logR, logW := io.Pipe()
	done := make(chan int, 1)
	go func() {
		done <- run(serveCtx, []string{"serve", "--roles=trigger,dns"}, source(env), &bytes.Buffer{}, logW)
		_ = logW.Close()
	}()
	waiting := map[string]bool{"trigger: listening": true, "dns: listening": true, "edge: listening": true}
	lines := bufio.NewScanner(logR)
	for len(waiting) > 0 && lines.Scan() {
		for msg := range waiting {
			if strings.Contains(lines.Text(), `"msg":"`+msg+`"`) {
				delete(waiting, msg)
			}
		}
	}
	if len(waiting) > 0 {
		t.Fatalf("the edge did not start: %v", waiting)
	}
	rest := &strings.Builder{}
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		_, _ = io.Copy(rest, logR)
	}()

	const value = "abcdefghijklmnopqrstuvwxy2"
	plain := &http.Client{Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+triggerAddr+"/"+value, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := plain.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "https://www.example.com/" {
		t.Errorf("GET = %d %s, want a redirect to the default target", res.StatusCode, res.Header.Get("Location"))
	}
	// The port of the trigger knows nothing of the fetch API.
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, "http://"+triggerAddr+edge.ItemsPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	res, err = plain.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "https://www.example.com/" {
		t.Errorf("GET %s on the trigger = %d, want the redirect of every path", edge.ItemsPath, res.StatusCode)
	}
	query := new(dns.Msg)
	query.SetQuestion(value+".t.example.com.", dns.TypeA)
	if _, _, err := (&dns.Client{Net: "tcp"}).ExchangeContext(ctx, query, dnsAddr); err != nil {
		t.Fatalf("DNS: %v", err)
	}

	collector := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}}}
	fetch := func(query string) edge.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+edgeAddr+edge.ItemsPath+query, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+secret)
		resp, err := collector.Do(req)
		if err != nil {
			t.Fatalf("fetch: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		var got edge.Response
		if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
			t.Fatalf("fetch = %d: %v", resp.StatusCode, err)
		}
		return got
	}
	// The DNS role answers before it records, so the query may arrive later.
	var got edge.Response
	for len(got.Items) < 2 && ctx.Err() == nil {
		got = fetch("")
	}
	var requests, queries int
	for _, it := range got.Items {
		if it.Request != nil && it.Request.Values[0] == value {
			requests++
		}
		if it.Query != nil && it.Query.Value == value {
			queries++
		}
	}
	if requests != 1 || queries != 1 {
		t.Fatalf("items hold %d requests and %d queries, want one of each", requests, queries)
	}

	stop()
	// The process keeps serving what it holds until it is fetched.
	if again := fetch(""); len(again.Items) != 2 {
		t.Errorf("items while stopping = %d", len(again.Items))
	}
	fetch("?after=" + got.Epoch + ":2")
	select {
	case code := <-done:
		<-drained
		if code != exitOK {
			t.Errorf("exit code = %d, want %d; log: %s", code, exitOK, rest)
		}
	case <-ctx.Done():
		t.Fatal("the edge did not stop")
	}
	if log := rest.String(); strings.Contains(log, value) || strings.Contains(log, secret) || strings.Contains(log, "entries lost") {
		t.Errorf("log = %s", log)
	}
}

func TestRun_EdgeRefusesACertificateItCannotRead(t *testing.T) {
	t.Parallel()

	env := map[string]string{
		"NYKTUS_TRIGGER_ADDR":             "127.0.0.1:0",
		"NYKTUS_TRIGGER_DEFAULT_REDIRECT": "https://www.example.com/",
		"NYKTUS_EDGE_ADDR":                "127.0.0.1:0",
		"NYKTUS_EDGE_TLS_CERT_FILE":       "/does/not/exist",
		"NYKTUS_EDGE_TLS_KEY_FILE":        "/does/not/exist",
		"NYKTUS_EDGE_SECRET_HASH":         strings.Repeat("ab", sha256.Size),
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var stderr bytes.Buffer
	if code := run(ctx, []string{"serve", "--roles=trigger"}, source(env), &bytes.Buffer{}, &stderr); code != exitFailure {
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, exitFailure, stderr.String())
	}
	if !strings.Contains(stderr.String(), "edge: open /does/not/exist") {
		t.Errorf("stderr = %s", stderr.String())
	}
	if strings.Contains(stderr.String(), "trigger: listening") {
		t.Errorf("the trigger accepted requests before the edge was checked: %s", stderr.String())
	}
}

func TestRun_EdgeRefusesAnAddressThatIsTaken(t *testing.T) {
	t.Parallel()

	taken, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = taken.Close() })
	certFile, keyFile, _ := edgeCertificate(t)
	env := map[string]string{
		"NYKTUS_TRIGGER_ADDR":             "127.0.0.1:0",
		"NYKTUS_TRIGGER_DEFAULT_REDIRECT": "https://www.example.com/",
		"NYKTUS_EDGE_ADDR":                taken.Addr().String(),
		"NYKTUS_EDGE_TLS_CERT_FILE":       certFile,
		"NYKTUS_EDGE_TLS_KEY_FILE":        keyFile,
		"NYKTUS_EDGE_SECRET_HASH":         strings.Repeat("ab", sha256.Size),
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var stderr bytes.Buffer
	if code := run(ctx, []string{"serve", "--roles=trigger"}, source(env), &bytes.Buffer{}, &stderr); code != exitFailure {
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, exitFailure, stderr.String())
	}
	if strings.Contains(stderr.String(), "trigger: listening") {
		t.Errorf("the trigger accepted requests before the edge was checked: %s", stderr.String())
	}
}

func TestRun_EdgeSecretPrintsTheSecretAndItsHash(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"edge-secret"}, source(nil), &stdout, &stderr); code != exitOK {
		t.Fatalf("exit code = %d; stderr: %s", code, stderr.String())
	}
	lines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("stdout = %q", stdout.String())
	}
	secret, okSecret := strings.CutPrefix(lines[0], "NYKTUS_COLLECTOR_EDGE_SECRET=")
	hash, okHash := strings.CutPrefix(lines[1], "NYKTUS_EDGE_SECRET_HASH=")
	sum := sha256.Sum256([]byte(secret))
	if !okSecret || !okHash || len(secret) != 43 || hash != hex.EncodeToString(sum[:]) {
		t.Errorf("stdout = %q", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want the secret in no log", stderr.String())
	}
	if code := run(t.Context(), []string{"edge-secret", "extra"}, source(nil), &bytes.Buffer{}, &bytes.Buffer{}); code != exitUsage {
		t.Errorf("with an argument: exit code = %d", code)
	}
}
