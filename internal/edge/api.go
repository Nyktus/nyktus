// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package edge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"nyktus.org/nyktus/internal/platform/httpx"
)

const (
	// holdTime is how long a fetch without entries waits for one. It stays
	// below the write timeout of the server.
	holdTime = 25 * time.Second
	// writeTime bounds the writing of an answer after the wait.
	writeTime = 30 * time.Second
	// drainTime is how long an edge that stops waits for the collector to
	// fetch what is left.
	drainTime = 10 * time.Second
)

// errAhead means that a fetch releases entries that no answer has held.
var errAhead = errors.New("after is ahead of what was sent")

// api answers the fetches of the collector. It is served on a listener of its
// own, never on the port of the trigger.
type api struct {
	b          *Buffer
	secretHash [sha256.Size]byte
	hold       time.Duration
	// stop ends the waiting fetches.
	stop <-chan struct{}
}

// ServeHTTP implements http.Handler. Whatever the request asks for, it is
// authenticated first.
func (a *api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.authenticated(r) {
		a.b.refuse()
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet || r.URL.Path != ItemsPath {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	epoch, after, ok := parseAfter(r.URL.RawQuery)
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if err := a.b.release(epoch, after); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !a.wait(r.Context()) {
		return
	}
	body, err := a.b.answer()
	if err != nil {
		a.b.logger.ErrorContext(r.Context(), "edge: answering failed", slog.Any("error", err))
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(writeTime))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

// authenticated compares the hash of the bearer token with the hash of the
// secret in constant time.
func (a *api) authenticated(r *http.Request) bool {
	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	sum := sha256.Sum256([]byte(secret))
	return subtle.ConstantTimeCompare(sum[:], a.secretHash[:]) == 1 && ok
}

// parseAfter reads the query, which is empty or "after=<epoch>:<number>".
func parseAfter(rawQuery string) (epoch string, after uint64, ok bool) {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", 0, false
	}
	if len(q) == 0 {
		return "", 0, true
	}
	if len(q) != 1 || len(q["after"]) != 1 {
		return "", 0, false
	}
	epoch, number, found := strings.Cut(q.Get("after"), ":")
	after, err = strconv.ParseUint(number, 10, 64)
	if !found || epoch == "" || err != nil {
		return "", 0, false
	}
	return epoch, after, true
}

// wait returns once entries wait, the hold time has passed or the edge stops,
// and reports whether the client is still there.
func (a *api) wait(ctx context.Context) bool {
	timer := time.NewTimer(a.hold)
	defer timer.Stop()
	for {
		n, changed := a.b.len()
		if n > 0 {
			return true
		}
		select {
		case <-changed:
		case <-timer.C:
			return true
		case <-a.stop:
			return true
		case <-ctx.Done():
			return false
		}
	}
}

// release drops the entries up to the number after, which the collector has
// recorded. A number of another run releases nothing.
func (b *Buffer) release(epoch string, after uint64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if epoch != b.epoch {
		return nil
	}
	if after > b.sent {
		return errAhead
	}
	n := 0
	for el := b.entries.Front(); el != nil && el.Value.(*entry).seq <= after; el = b.entries.Front() {
		b.remove(el)
		n++
	}
	b.acked = max(b.acked, after)
	if n > 0 {
		b.counts.fetched += n
		b.notify()
	}
	return nil
}

// answer returns the encoded Response with the oldest entries, at most MaxItems
// and MaxResponseBytes.
func (b *Buffer) answer() ([]byte, error) {
	b.mu.Lock()
	now := b.now()
	b.expire(now)
	epoch, acked := b.epoch, b.acked
	items := make([]Item, 0, min(b.entries.Len(), MaxItems))
	for el := b.entries.Front(); el != nil && len(items) < MaxItems; el = el.Next() {
		items = append(items, el.Value.(*entry).item(now))
	}
	b.mu.Unlock()
	// Encoding happens without the lock, so that the trigger never waits for
	// it. Entries are not changed once they are in the buffer.
	body, last, err := encode(epoch, acked, items)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	b.sent = max(b.sent, last)
	b.mu.Unlock()
	return body, nil
}

// encode returns the answer with as many of the items as fit into
// MaxResponseBytes, and the number of the last one it holds.
func encode(epoch string, acked uint64, items []Item) (body []byte, last uint64, err error) {
	var parts []json.RawMessage
	// The envelope is far below the room that is left for it.
	size := 1024
	for _, it := range items {
		part, err := marshal(it)
		if err != nil {
			return nil, 0, err
		}
		if size += len(part) + 1; size > MaxResponseBytes {
			break
		}
		parts = append(parts, part)
		last = it.Seq
	}
	if parts == nil {
		parts = []json.RawMessage{}
	}
	body, err = marshal(struct {
		Epoch string            `json:"epoch"`
		Acked uint64            `json:"acked"`
		Items []json.RawMessage `json:"items"`
	}{epoch, acked, parts})
	return body, last, err
}

// marshal encodes v without the HTML escapes of encoding/json, which would turn
// one byte that an attacker chose into six.
func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("encode answer: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// ServeOptions configure Serve.
type ServeOptions struct {
	Listener    net.Listener
	Certificate tls.Certificate
	// SecretHash is the SHA-256 of the secret with which the collector fetches.
	SecretHash [sha256.Size]byte
	// Stopped is closed once nothing records into the buffer anymore.
	Stopped <-chan struct{}
}

// Serve answers the fetches of the collector over TLS until ctx is canceled.
// Then it waits until Stopped is closed and, for up to ten seconds, until the
// collector has fetched everything, so that a restart of an edge loses nothing
// while the collector is there.
func (b *Buffer) Serve(ctx context.Context, o ServeOptions) error {
	return b.serve(ctx, o, holdTime, drainTime)
}

func (b *Buffer) serve(ctx context.Context, o ServeOptions, hold, drain time.Duration) error {
	stop := make(chan struct{})
	srv := newHTTPServer(slog.New(handshakeCounter{b.logger.Handler(), b}))
	srv.Handler = &api{b: b, secretHash: o.SecretHash, hold: hold, stop: stop}
	// Both ends are Nyktus, so nothing older than TLS 1.3 is needed.
	ln := tls.NewListener(o.Listener, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{o.Certificate},
		NextProtos:   []string{"http/1.1"},
	})

	srvCtx, stopServer := context.WithCancel(context.WithoutCancel(ctx))
	defer stopServer()
	served := make(chan error, 1)
	go func() { served <- httpx.Serve(srvCtx, srv, ln) }()

	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	<-o.Stopped
	b.waitEmpty(context.WithoutCancel(ctx), drain)
	close(stop)
	stopServer()
	return <-served
}

// newHTTPServer returns the server of the API without its handler.
func newHTTPServer(logger *slog.Logger) *http.Server { return httpx.NewServer(nil, logger) }

// handshakeCounter counts the failed TLS handshakes that net/http reports one
// by one, so that whoever reaches the port cannot fill the log with them, and
// passes everything else on.
type handshakeCounter struct {
	slog.Handler
	b *Buffer
}

// Handle implements slog.Handler.
func (h handshakeCounter) Handle(ctx context.Context, r slog.Record) error {
	if strings.HasPrefix(r.Message, "http: TLS handshake error") {
		h.b.mu.Lock()
		defer h.b.mu.Unlock()
		h.b.counts.handshakes++
		return nil
	}
	return h.Handler.Handle(ctx, r)
}

// waitEmpty returns once no entry waits, or after the time d, and logs how many
// entries are lost then.
func (b *Buffer) waitEmpty(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		n, changed := b.len()
		if n == 0 {
			return
		}
		select {
		case <-changed:
		case <-timer.C:
			// Entries that grew too old meanwhile are counted as that.
			if n, _ = b.len(); n > 0 {
				b.logger.WarnContext(ctx, "edge: entries lost on stop", slog.Int("entries", n))
			}
			return
		}
	}
}
