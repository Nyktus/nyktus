// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package collector

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"nyktus.org/nyktus/internal/edge"
)

const (
	testSecret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	testEpoch  = "6f1c2a9e-3b7d-4e15-9a60-1d8f5c4b2e07"
)

func TestDecodeAnswer(t *testing.T) {
	t.Parallel()

	items := func(numbers ...string) string {
		parts := make([]string, len(numbers))
		for i, n := range numbers {
			parts[i] = `{"seq":` + n + `,"age_ms":0}`
		}
		return `[` + strings.Join(parts, ",") + `]`
	}
	body := func(epoch, acked, entries string) string {
		return `{"epoch":"` + epoch + `","acked":` + acked + `,"items":` + entries + `}`
	}
	many := make([]string, edge.MaxItems+1)
	for i := range many {
		many[i] = strconv.Itoa(i + 1)
	}
	here := position{testEpoch, 5}
	elsewhere := position{"00000000-1111-4222-8333-444444444444", 5}
	maxSeq := strconv.FormatUint(math.MaxInt64, 10)
	beyond := strconv.FormatUint(math.MaxInt64+1, 10)

	for _, tt := range []struct {
		name  string
		after position
		body  string
		ok    bool
	}{
		{"entries after the place", here, body(testEpoch, "5", items("6", "9")), true},
		{"no entries", here, body(testEpoch, "5", "[]"), true},
		{"another run starts anew", elsewhere, body(testEpoch, "0", items("1")), true},
		{"as many entries as allowed", position{}, body(testEpoch, "0", items(many[:edge.MaxItems]...)), true},
		{"the highest numbers", here, body(testEpoch, maxSeq, items(maxSeq)), true},
		{"too many entries", position{}, body(testEpoch, "0", items(many...)), false},
		{"an entry at the place", here, body(testEpoch, "5", items("5")), false},
		{"number 0", elsewhere, body(testEpoch, "0", items("0")), false},
		{"a repeated number", here, body(testEpoch, "5", items("6", "6")), false},
		{"falling numbers", here, body(testEpoch, "5", items("7", "6")), false},
		{"a number beyond the database", here, body(testEpoch, "5", items(beyond)), false},
		{"a released number beyond the database", here, body(testEpoch, beyond, "[]"), false},
		{"no epoch", here, `{"acked":0,"items":[]}`, false},
		{"the epoch of no run", here, body(noEpoch, "0", "[]"), false},
		{"an epoch in upper case", here, body(strings.ToUpper(testEpoch), "0", "[]"), false},
		{"an epoch with a suffix", here, body(testEpoch+"x", "0", "[]"), false},
		{"an unknown member", here, `{"epoch":"` + testEpoch + `","acked":0,"items":[],"new":1}`, false},
		{"an unknown member of an entry", here, body(testEpoch, "5", `[{"seq":6,"age_ms":0,"mail":{}}]`), false},
		{"data after the answer", here, body(testEpoch, "5", "[]") + `{}`, false},
		{"no JSON", here, "<html>", false},
		{"too large", here, body(testEpoch, "5", "[]") + strings.Repeat(" ", edge.MaxResponseBytes), false},
	} {
		_, err := decodeAnswer([]byte(tt.body), tt.after)
		if (err == nil) != tt.ok || (err != nil && !errors.Is(err, errAnswer)) {
			t.Errorf("%s: error = %v, want accepted %t", tt.name, err, tt.ok)
		}
	}
}

// tlsEdge serves handler as an edge would be reached and returns a Collector
// for it that has no database.
func tlsEdge(t *testing.T, config *tls.Config, handler http.HandlerFunc) (*Collector, Edge) {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	srv.TLS = config
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	c := &Collector{secret: testSecret, client: newHTTPClient(roots), now: fixedNow}
	return c, Edge{Name: "dmz", URL: srv.URL}
}

func emptyAnswer(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte(`{"epoch":"` + testEpoch + `","acked":0,"items":[]}`))
}

func TestFetch_AsksForTheEntriesAfterThePlaceWithTheSecret(t *testing.T) {
	t.Parallel()

	var got []string
	c, e := tlsEdge(t, nil, func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.String()+" "+r.Header.Get("Authorization")+" "+r.Header.Get("Accept-Encoding"))
		emptyAnswer(w, r)
	})
	for _, after := range []position{{epoch: noEpoch}, {testEpoch, 12}} {
		if _, err := c.fetch(t.Context(), e, after); err != nil {
			t.Fatalf("fetch() error = %v", err)
		}
	}
	want := []string{
		"GET /v1/items Bearer " + testSecret + " ",
		"GET /v1/items?after=" + testEpoch + ":12 Bearer " + testSecret + " ",
	}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("requests = %q, want %q", got, want)
	}
}

// A redirect would send the secret to whoever the edge names.
func TestFetch_FollowsNoRedirect(t *testing.T) {
	t.Parallel()

	var followed atomic.Bool
	c, e := tlsEdge(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			followed.Store(true)
			emptyAnswer(w, r)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	})
	_, err := c.fetch(t.Context(), e, position{epoch: noEpoch})
	if err == nil || !strings.Contains(err.Error(), "answered 307") || followed.Load() {
		t.Errorf("fetch() error = %v, followed %t; want the redirect refused", err, followed.Load())
	}
}

func TestFetch_TakesAnAnswerOnlyWithStatus200(t *testing.T) {
	t.Parallel()

	c, e := tlsEdge(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		emptyAnswer(w, r)
	})
	if _, err := c.fetch(t.Context(), e, position{epoch: noEpoch}); err == nil || !strings.Contains(err.Error(), "answered 401") {
		t.Errorf("fetch() error = %v, want the status", err)
	}
}

func TestFetch_RefusesAnAnswerThatIsTooLarge(t *testing.T) {
	t.Parallel()

	c, e := tlsEdge(t, nil, func(w http.ResponseWriter, r *http.Request) {
		emptyAnswer(w, r)
		_, _ = w.Write([]byte(strings.Repeat(" ", edge.MaxResponseBytes)))
	})
	if _, err := c.fetch(t.Context(), e, position{epoch: noEpoch}); !errors.Is(err, errAnswer) {
		t.Errorf("fetch() error = %v, want errAnswer", err)
	}
}

func TestFetch_OnlyOverTLS13(t *testing.T) {
	t.Parallel()

	var asked atomic.Bool
	old := &tls.Config{MaxVersion: tls.VersionTLS12} //nolint:gosec // G402: the old version is what the test offers.
	c, e := tlsEdge(t, old, func(http.ResponseWriter, *http.Request) { asked.Store(true) })
	if _, err := c.fetch(t.Context(), e, position{epoch: noEpoch}); err == nil || asked.Load() {
		t.Errorf("fetch() error = %v, asked %t; want no request over TLS 1.2", err, asked.Load())
	}
}

func TestFetch_SendsNothingToAnUntrustedCertificate(t *testing.T) {
	t.Parallel()

	var asked atomic.Bool
	c, e := tlsEdge(t, nil, func(http.ResponseWriter, *http.Request) { asked.Store(true) })
	c.client = newHTTPClient(nil) // the certificates of the system only
	_, err := c.fetch(t.Context(), e, position{epoch: noEpoch})
	var unknown x509.UnknownAuthorityError
	var invalid *tls.CertificateVerificationError
	if (!errors.As(err, &unknown) && !errors.As(err, &invalid)) || asked.Load() {
		t.Errorf("fetch() error = %v, asked %t; want a certificate error and no request", err, asked.Load())
	}
}

func TestNewHTTPClient_UsesNoProxyAndIsBounded(t *testing.T) {
	t.Parallel()

	client := newHTTPClient(nil)
	tr, ok := client.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("transport = %T, want one without a proxy", client.Transport)
	}
	// The edge holds a fetch for 25 seconds.
	if client.Timeout != fetchTimeout || tr.ResponseHeaderTimeout != headerTimeout || tr.MaxResponseHeaderBytes != maxHeaderBytes {
		t.Errorf("limits = %v %v %d", client.Timeout, tr.ResponseHeaderTimeout, tr.MaxResponseHeaderBytes)
	}
}

// Only JSON of another form points at the version of the collector.
func TestDecodeAnswer_NamesWhatIsWrong(t *testing.T) {
	t.Parallel()

	for body, want := range map[string]string{
		"<html>":                                "check the address",
		"":                                      "check the address",
		`{"epoch":"` + testEpoch + `","new":1}`: "at least as new as the edge",
		`{"epoch":"` + testEpoch + `","acked":"1"}`: "at least as new as the edge",
	} {
		_, err := decodeAnswer([]byte(body), position{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error = %v, want %q", body, err, want)
		}
	}
}
