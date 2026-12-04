// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package collector

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"nyktus.org/nyktus/internal/edge"
)

const (
	dialTimeout = 10 * time.Second
	// headerTimeout is how long an edge may take to start its answer. It holds
	// a fetch without entries for 25 seconds.
	headerTimeout = 40 * time.Second
	// fetchTimeout bounds a whole fetch, with the answer.
	fetchTimeout   = time.Minute
	maxHeaderBytes = 16 << 10
)

// errAnswer means that an edge sent something that is not an answer of the
// fetch API. It names no content of the answer, which the edge chose.
var errAnswer = errors.New("invalid answer of the edge")

var epochPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// newHTTPClient returns the client of the fetch API. The addresses come from
// the operator, who runs the edges, so they are not checked like those that a
// user of the console supplies, and may well be internal.
func newHTTPClient(roots *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: fetchTimeout,
		// The transport has no Proxy, so that none of the environment sees the
		// secret or the entries.
		Transport: &http.Transport{
			DialContext:            (&net.Dialer{Timeout: dialTimeout}).DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots},
			TLSHandshakeTimeout:    dialTimeout,
			ResponseHeaderTimeout:  headerTimeout,
			MaxResponseHeaderBytes: maxHeaderBytes,
			// The size of an answer is what was sent.
			DisableCompression: true,
		},
		// A redirect would send the secret elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// answer is a checked answer of an edge.
type answer struct {
	edge.Response
	// fetched is when the answer arrived, from which the age that it names is
	// counted. It carries the monotonic clock.
	fetched time.Time
}

// fetch asks e for the entries after the place after, which the edge releases.
func (c *Collector) fetch(ctx context.Context, e Edge, after position) (answer, error) {
	target := e.URL + edge.ItemsPath
	if after.epoch != noEpoch {
		target += "?after=" + after.epoch + ":" + strconv.FormatUint(after.seq, 10)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return answer{}, fmt.Errorf("fetch: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	resp, err := c.client.Do(req)
	if err != nil {
		return answer{}, fmt.Errorf("fetch: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	a := answer{fetched: c.now()}
	if resp.StatusCode != http.StatusOK {
		return answer{}, fmt.Errorf("fetch: the edge answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, edge.MaxResponseBytes+1))
	if err != nil {
		return answer{}, fmt.Errorf("fetch: %w", err)
	}
	if a.Response, err = decodeAnswer(body, after); err != nil {
		return answer{}, fmt.Errorf("fetch: %w", err)
	}
	return a, nil
}

// decodeAnswer decodes the answer to a fetch of the entries after the place
// after. It refuses the whole answer unless it is one that an edge of the same
// version writes: an unknown member means that the edge is newer than the
// collector, which must not lose what it does not know.
func decodeAnswer(body []byte, after position) (edge.Response, error) {
	if len(body) > edge.MaxResponseBytes {
		return edge.Response{}, fmt.Errorf("%w: too large", errAnswer)
	}
	var r edge.Response
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		// Neither text names the error, which may quote the answer.
		if !json.Valid(body) {
			return edge.Response{}, fmt.Errorf("%w: not JSON; check the address of the edge", errAnswer)
		}
		return edge.Response{}, fmt.Errorf("%w: not the JSON of this version; the collector must be at least as new as the edge", errAnswer)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return edge.Response{}, fmt.Errorf("%w: data after the answer", errAnswer)
	}
	switch {
	case !epochPattern.MatchString(r.Epoch) || r.Epoch == noEpoch:
		return edge.Response{}, fmt.Errorf("%w: epoch", errAnswer)
	case len(r.Items) > edge.MaxItems:
		return edge.Response{}, fmt.Errorf("%w: too many entries", errAnswer)
	case r.Acked > math.MaxInt64:
		return edge.Response{}, fmt.Errorf("%w: released number", errAnswer)
	}
	// Numbers rise, and beyond the place that was asked for, so that an entry
	// that was recorded is not recorded again.
	last := after.on(r.Epoch)
	for _, it := range r.Items {
		if it.Seq <= last || it.Seq > math.MaxInt64 {
			return edge.Response{}, fmt.Errorf("%w: number of an entry", errAnswer)
		}
		last = it.Seq
	}
	return r, nil
}
