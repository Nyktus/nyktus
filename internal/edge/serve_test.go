// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package edge

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"nyktus.org/nyktus/internal/trigger"
)

func certificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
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
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

type served struct {
	url     string
	client  *http.Client
	pool    *x509.CertPool
	cancel  context.CancelFunc
	stopped chan struct{}
	done    chan error
}

func serveBuffer(t *testing.T, b *Buffer, drain time.Duration) *served {
	t.Helper()
	cert, pool := certificate(t)
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	s := &served{
		url:    "https://" + ln.Addr().String(),
		client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}}},
		pool:   pool, cancel: cancel, stopped: make(chan struct{}), done: make(chan error, 1),
	}
	o := ServeOptions{Listener: ln, Certificate: cert, SecretHash: sha256.Sum256([]byte(testSecret)), Stopped: s.stopped}
	go func() { s.done <- b.serve(ctx, o, time.Hour, drain) }()
	t.Cleanup(cancel)
	return s
}

func (s *served) fetch(t *testing.T, query string) Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.url+ItemsPath+query, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testSecret)
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var res Response
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		t.Fatalf("fetch = %d: %v", resp.StatusCode, err)
	}
	return res
}

func (s *served) running(t *testing.T) {
	t.Helper()
	select {
	case err := <-s.done:
		t.Fatalf("Serve() returned early: %v", err)
	default:
	}
}

func (s *served) wait(t *testing.T) {
	t.Helper()
	select {
	case err := <-s.done:
		if err != nil {
			t.Fatalf("Serve() error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve() did not return")
	}
}

func TestServe_OnlyOverTLS13(t *testing.T) {
	t.Parallel()

	b, _, _ := newBuffer(MinBufferBytes)
	queue(t, b, request())
	s := serveBuffer(t, b, time.Millisecond)
	if got := s.fetch(t, ""); len(got.Items) != 1 {
		t.Fatalf("items = %v", numbers(got))
	}

	oldConfig := &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, RootCAs: s.pool} //nolint:gosec // G402: the old version is what the test offers.
	old := &tls.Dialer{Config: oldConfig}
	if conn, err := old.DialContext(t.Context(), "tcp", strings.TrimPrefix(s.url, "https://")); err == nil {
		_ = conn.Close()
		t.Error("a handshake with TLS 1.2 succeeded")
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+strings.TrimPrefix(s.url, "https://")+ItemsPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testSecret)
	if resp, err := http.DefaultTransport.RoundTrip(req); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("the API answers without TLS")
		}
	}
}

func TestServe_StopsOnceTheCollectorHasEverything(t *testing.T) {
	t.Parallel()

	b, _, log := newBuffer(MinBufferBytes)
	s := serveBuffer(t, b, time.Hour)
	queue(t, b, request())
	s.fetch(t, "")
	s.cancel()
	// What the trigger records while it stops is still fetched.
	s.running(t)
	queue(t, b, request())
	close(s.stopped)
	got := s.fetch(t, "")
	if len(got.Items) != 2 {
		t.Fatalf("items while stopping = %v", numbers(got))
	}
	s.running(t)
	// The last fetch releases the entries and finds none.
	if rest := s.fetch(t, "?after="+at(got, 2)); len(rest.Items) != 0 {
		t.Errorf("items = %v", numbers(rest))
	}
	s.wait(t)
	if strings.Contains(log.String(), "entries lost") {
		t.Errorf("log = %s", log)
	}
}

// Entries are only counted as lost once nothing records anymore.
func TestServe_WaitsForTheRolesThatRecord(t *testing.T) {
	t.Parallel()

	b, _, _ := newBuffer(MinBufferBytes)
	s := serveBuffer(t, b, time.Millisecond)
	queue(t, b, request())
	s.cancel()
	for range 3 {
		if got := s.fetch(t, ""); len(got.Items) != 1 {
			t.Fatalf("items = %v", numbers(got))
		}
	}
	s.running(t)
	close(s.stopped)
	s.wait(t)
}

func TestServe_GivesUpOnACollectorThatDoesNotCome(t *testing.T) {
	t.Parallel()

	b, _, log := newBuffer(MinBufferBytes)
	s := serveBuffer(t, b, time.Millisecond)
	queue(t, b, request())
	close(s.stopped)
	s.cancel()
	s.wait(t)
	if !strings.Contains(log.String(), `"msg":"edge: entries lost on stop","entries":1`) {
		t.Errorf("log = %s", log)
	}
}

func TestServe_DoesNotCountEntriesThatExpiredWhileStoppingAsLost(t *testing.T) {
	t.Parallel()

	b, c, log := newBuffer(MinBufferBytes)
	queue(t, b, request())
	// The entry grows too old after it was first counted.
	var calls int
	b.now = func() time.Time {
		if calls++; calls == 1 {
			return c.Now()
		}
		return c.Now().Add(2 * time.Hour)
	}
	b.waitEmpty(t.Context(), time.Millisecond)
	if strings.Contains(log.String(), "entries lost") {
		t.Errorf("log = %s", log)
	}
}

func TestNewSecret(t *testing.T) {
	t.Parallel()

	secret, hash := NewSecret()
	raw, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || len(raw) != 32 || hash != sha256.Sum256([]byte(secret)) {
		t.Errorf("secret of %d bytes, %v", len(raw), err)
	}
	if other, _ := NewSecret(); other == secret {
		t.Error("two secrets are equal")
	}
}

// The trigger of an edge answers like every trigger, with the default target,
// whatever the buffer does with what it received, and it does not serve the API
// of the edge.
func TestTrigger_OfAnEdgeAnswersEveryRequestWithTheDefault(t *testing.T) {
	t.Parallel()

	b, c, log := newBuffer(MinBufferBytes)
	h := trigger.New(trigger.Options{
		Logger: slog.New(slog.NewJSONHandler(log, nil)), Recorder: b.Trigger(), Reporter: b.Trigger(),
		DefaultRedirect: "https://www.example.com/",
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	client := &http.Client{Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	answer := func(method, path, body, authorization string) string {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		got, _ := io.ReadAll(resp.Body)
		resp.Header.Del("Date")
		var head strings.Builder
		_ = resp.Header.Write(&head)
		return resp.Status + "\n" + head.String() + string(got)
	}

	const report = `{"version":3,"type":"heartbeat"}`
	get := answer(http.MethodGet, "/nothing", "", "")
	post := answer(http.MethodPost, "/nothing", "", "")
	if !strings.HasPrefix(get, "302") || !strings.Contains(get, "Location: https://www.example.com/") {
		t.Fatalf("GET = %s", get)
	}
	check := func(state string) {
		t.Helper()
		for name, got := range map[string][2]string{
			"value":    {answer(http.MethodGet, "/"+value, "", ""), get},
			"API path": {answer(http.MethodGet, ItemsPath, "", "Bearer "+testSecret), get},
			"POST":     {answer(http.MethodPost, "/"+value, "x", ""), post},
			"report":   {answer(http.MethodPost, "/", report, "Bearer "+testSecret), post},
		} {
			if got[0] != got[1] {
				t.Errorf("%s, %s: %s, want %s", state, name, got[0], got[1])
			}
		}
	}
	check("queued")
	fill(t, func() bool { return queue(t, b, largeRequest()) == trigger.OutcomeQueued })
	for range 20 {
		queue(t, b, request())
	}
	fill(t, func() bool { return queue(t, b, request()) == trigger.OutcomeQueued })
	check("full")
	c.advance(2 * time.Hour)
	check("after entries grew too old")
	for _, want := range []string{`"outcome":"queued"`, `"outcome":"dropped"`} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("log lacks %s", want)
		}
	}
}
