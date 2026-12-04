// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package edge lets the trigger and the DNS role run without a database, such
// as in a perimeter network that may open no connection inwards. They record
// into a Buffer in memory, and the collector fetches the entries from inside
// through the handler of the Buffer.
//
// An edge decides nothing. It cannot tell whether a value or a secret exists,
// learns nothing of what becomes of an entry and never receives anything from
// inside but the number up to which its entries arrived. What it holds includes
// the passwords that attackers typed into honeypots, so entries stay in memory,
// never reach a disk or a log, and leave it after an hour, within a minute
// of that at the latest.
package edge

import (
	"bytes"
	"container/list"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"nyktus.org/nyktus/internal/dns"
	"nyktus.org/nyktus/internal/trigger"
)

const (
	// maxAge is how long an entry waits for the collector. The database takes
	// no longer delay.
	maxAge = time.Hour
	// MinBufferBytes and MaxBufferBytes bound the size of a Buffer. The smallest
	// one holds several reports of the largest size in the part of reports.
	MinBufferBytes = 1 << 20
	// MaxBufferBytes is the largest size of a Buffer.
	MaxBufferBytes = 1 << 30
	// DefaultBufferBytes is the size of a Buffer unless the operator sets one.
	DefaultBufferBytes = 64 << 20
	// entryOverhead is counted for every entry besides its content, for what
	// holds it, so that a flood of tiny entries does not outgrow the bound.
	entryOverhead = 256
	// maxHeartbeats bounds the honeypots whose heartbeat waits. An edge cannot
	// tell a secret from an invented one, so the table is bounded by itself and
	// not by the number of honeypots.
	maxHeartbeats = 4096
	// maxHeartbeatBytes bounds a heartbeat. One of a sensor is below 100 bytes,
	// but a report may be padded with space up to the limit of the trigger.
	maxHeartbeatBytes = 1024
	// logInterval is how often an edge logs what happened to its entries.
	logInterval = time.Minute
)

// kind is what an entry takes its room from. Each kind has a bound of its own,
// so that a flood of one never leaves no room for another: the requests of
// honeytokens and the queries of DNS are for anyone to send, as is anything in
// the form of a report.
type kind int

const (
	kindReport kind = iota
	kindRequest
	kindQuery
	// kindHeartbeat is bounded by number, not by bytes.
	kindHeartbeat
	kinds
)

// shares are the eighths of the buffer that the kinds with a bound in bytes
// hold. Reports are by far the largest entries.
var shares = [kinds]int{kindReport: 4, kindRequest: 3, kindQuery: 1}

// entry is what waits for the collector: exactly one of request, query and
// report is set.
type entry struct {
	seq  uint64
	kind kind
	// arrived carries the monotonic clock, from which the age of the entry is
	// measured.
	arrived time.Time
	size    int
	request *trigger.Request
	query   *dns.Query
	report  *report
}

// report is a report of a sensor as it arrived, with the hash of its secret.
type report struct {
	secretHash [sha256.Size]byte
	body       []byte
}

// counts are what happened to entries since they were last logged.
type counts struct {
	queued, fetched, full, tooOld, tooLarge, refused, handshakes int
}

// Buffer holds what the trigger and the DNS role of an edge received until the
// collector has recorded it. Run must run alongside it.
type Buffer struct {
	logger *slog.Logger
	// epoch names this Buffer. The numbers of the entries start anew with every
	// process, so the collector must tell the runs apart.
	epoch string
	now   func() time.Time

	mu sync.Mutex
	// entries holds every entry in the order of its number.
	entries list.List
	// heartbeats holds the one or two that wait of each secret, the oldest
	// first.
	heartbeats map[[sha256.Size]byte][]*list.Element
	used       [kinds]int
	limit      [kinds]int
	// last is the number of the newest entry, sent the highest that an answer
	// held and acked the highest that the collector, or someone with its
	// secret, has released.
	last, sent, acked uint64
	// changed is closed and replaced when entries arrive or leave.
	changed chan struct{}
	counts  counts
}

// New returns an empty Buffer of at most size bytes besides its heartbeats.
func New(logger *slog.Logger, size int) *Buffer {
	if logger == nil || size < MinBufferBytes || size > MaxBufferBytes {
		panic("edge: missing logger or size out of bounds")
	}
	b := &Buffer{
		logger:     logger,
		epoch:      newEpoch(),
		now:        time.Now,
		heartbeats: map[[sha256.Size]byte][]*list.Element{},
		changed:    make(chan struct{}),
	}
	for k, share := range shares {
		b.limit[k] = size / 8 * share
	}
	return b
}

// newEpoch returns a random UUID of version 4.
func newEpoch() string {
	var u [16]byte
	_, _ = rand.Read(u[:]) // never fails
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:])
}

// Trigger returns what the handler of the trigger records into.
func (b *Buffer) Trigger() Trigger { return Trigger{b} }

// DNS returns what the handler of the DNS role records into.
func (b *Buffer) DNS() DNS { return DNS{b} }

// Trigger implements trigger.Recorder and trigger.Reporter on a Buffer.
type Trigger struct{ b *Buffer }

// DNS implements dns.Recorder on a Buffer.
type DNS struct{ b *Buffer }

var (
	_ trigger.Recorder = Trigger{}
	_ trigger.Reporter = Trigger{}
	_ dns.Recorder     = DNS{}
)

// Record implements trigger.Recorder. The result names no redirect target,
// because an edge knows none, so every request is sent to the default target.
func (t Trigger) Record(_ context.Context, r trigger.Request) (trigger.Result, error) {
	if err := r.Validate(); err != nil {
		return trigger.Result{}, fmt.Errorf("queue request: %w", err)
	}
	// The strings of a request may be slices of the whole path or header, which
	// would stay in memory beyond what is counted.
	values := make([]string, len(r.Values))
	size := 0
	for i, v := range r.Values {
		values[i] = strings.Clone(v)
		size += len(v)
	}
	r.Values = values
	for _, s := range []*string{&r.Method, &r.UserAgent, &r.Referer, &r.AcceptLanguage, &r.Body} {
		*s = strings.Clone(*s)
		size += len(*s)
	}
	if !t.b.add(&entry{kind: kindRequest, size: size, request: &r}, r.ReceivedAt) {
		return trigger.Result{Outcome: trigger.OutcomeDropped}, nil
	}
	return trigger.Result{Outcome: trigger.OutcomeQueued}, nil
}

// errNoReport means that a session or heartbeat does not come from
// trigger.DecodeReport.
var errNoReport = errors.New("report without its bytes or the hash of its secret")

// RecordSession implements trigger.Reporter. It keeps the report as it arrived,
// so s must come from trigger.DecodeReport.
func (t Trigger) RecordSession(_ context.Context, secretHash []byte, s trigger.Session) (trigger.ReportResult, error) {
	r, err := newReport(secretHash, s.Raw)
	if err != nil {
		return trigger.ReportResult{}, fmt.Errorf("queue session: %w", err)
	}
	return reportResult(t.b.add(&entry{kind: kindReport, size: len(r.body) + len(r.secretHash), report: r}, s.ReceivedAt)), nil
}

// RecordHeartbeat implements trigger.Reporter. Of a secret, the oldest and the
// newest heartbeat wait: the newest alone would move to the end of the queue
// again and again, and during a long backlog never reach the collector, so that
// the honeypot would look offline. h must come from trigger.DecodeReport.
func (t Trigger) RecordHeartbeat(_ context.Context, secretHash []byte, h trigger.Heartbeat) (trigger.ReportResult, error) {
	r, err := newReport(secretHash, h.Raw)
	if err != nil {
		return trigger.ReportResult{}, fmt.Errorf("queue heartbeat: %w", err)
	}
	return reportResult(t.b.add(&entry{kind: kindHeartbeat, report: r}, h.ReceivedAt)), nil
}

func newReport(secretHash, body []byte) (*report, error) {
	if len(secretHash) != sha256.Size || len(body) == 0 {
		return nil, errNoReport
	}
	r := &report{body: bytes.Clone(body)}
	copy(r.secretHash[:], secretHash)
	return r, nil
}

func reportResult(queued bool) trigger.ReportResult {
	if !queued {
		return trigger.ReportResult{Outcome: trigger.ReportDropped}
	}
	return trigger.ReportResult{Outcome: trigger.ReportQueued}
}

// Record implements dns.Recorder.
func (d DNS) Record(_ context.Context, q dns.Query) (dns.Result, error) {
	if err := q.Validate(); err != nil {
		return dns.Result{}, fmt.Errorf("queue query: %w", err)
	}
	size := 0
	for _, s := range []*string{&q.Value, &q.Zone, &q.Prefix, &q.QType, &q.Transport} {
		*s = strings.Clone(*s)
		size += len(*s)
	}
	if !d.b.add(&entry{kind: kindQuery, size: size, query: &q}, q.ReceivedAt) {
		return dns.Result{Outcome: dns.OutcomeDropped}, nil
	}
	return dns.Result{Outcome: dns.OutcomeQueued}, nil
}

// add appends e, which arrived at received, or now for the zero time, and
// reports whether there was room. A full buffer keeps what it holds and drops
// the new entry: the first request of a honeytoken raises the alert, and a
// flood that follows must not push it out.
func (b *Buffer) add(e *entry, received time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.expire(now)
	e.arrived = received
	if received.IsZero() {
		e.arrived = now
	}
	e.size += entryOverhead

	if e.kind == kindHeartbeat {
		if len(e.report.body) > maxHeartbeatBytes {
			b.counts.tooLarge++
			return false
		}
		switch waiting := b.heartbeats[e.report.secretHash]; {
		case len(waiting) == 2:
			b.remove(waiting[1])
		case len(waiting) == 0 && len(b.heartbeats) >= maxHeartbeats:
			b.counts.full++
			return false
		}
	} else if b.used[e.kind]+e.size > b.limit[e.kind] {
		b.counts.full++
		return false
	}

	b.last++
	e.seq = b.last
	el := b.entries.PushBack(e)
	if e.kind == kindHeartbeat {
		b.heartbeats[e.report.secretHash] = append(b.heartbeats[e.report.secretHash], el)
	} else {
		b.used[e.kind] += e.size
	}
	b.counts.queued++
	b.notify()
	return true
}

// remove takes an entry out. The caller holds mu.
func (b *Buffer) remove(el *list.Element) {
	e := b.entries.Remove(el).(*entry)
	if e.kind == kindHeartbeat {
		hash := e.report.secretHash
		rest := slices.DeleteFunc(b.heartbeats[hash], func(other *list.Element) bool { return other == el })
		if len(rest) == 0 {
			delete(b.heartbeats, hash)
		} else {
			b.heartbeats[hash] = rest
		}
	} else {
		b.used[e.kind] -= e.size
	}
}

// expire drops the entries that are too old. The caller holds mu. Entries are
// in the order of their arrival, apart from the moment between a query and its
// recording, so the search ends at the first one that is young enough.
func (b *Buffer) expire(now time.Time) {
	for el := b.entries.Front(); el != nil && now.Sub(el.Value.(*entry).arrived) > maxAge; el = b.entries.Front() {
		b.remove(el)
		b.counts.tooOld++
	}
}

// notify wakes whoever waits for a change. The caller holds mu.
func (b *Buffer) notify() {
	close(b.changed)
	b.changed = make(chan struct{})
}

// len returns the number of entries that wait, and a channel that is closed
// with the next change.
func (b *Buffer) len() (int, <-chan struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.expire(b.now())
	return b.entries.Len(), b.changed
}

// refuse counts a fetch without the secret of the edge.
func (b *Buffer) refuse() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.counts.refused++
}

// Run drops entries that grow too old and logs what happened to entries, at
// most once per interval and only as counts, until ctx is canceled.
func (b *Buffer) Run(ctx context.Context) {
	ticker := time.NewTicker(logInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			b.flush(ctx)
		case <-ctx.Done():
			b.flush(context.WithoutCancel(ctx))
			return
		}
	}
}

func (b *Buffer) flush(ctx context.Context) {
	b.mu.Lock()
	b.expire(b.now())
	c, waiting := b.counts, b.entries.Len()
	b.counts = counts{}
	b.mu.Unlock()

	if c.queued > 0 || c.fetched > 0 {
		b.logger.InfoContext(ctx, "edge: entries",
			slog.Int("queued", c.queued), slog.Int("fetched", c.fetched), slog.Int("waiting", waiting))
	}
	for _, d := range []struct {
		reason string
		n      int
	}{{"full", c.full}, {"too_old", c.tooOld}, {"too_large", c.tooLarge}} {
		if d.n > 0 {
			b.logger.WarnContext(ctx, "edge: entries dropped", slog.String("reason", d.reason), slog.Int("entries", d.n))
		}
	}
	if c.handshakes > 0 {
		b.logger.WarnContext(ctx, "edge: handshakes failed", slog.Int("connections", c.handshakes))
	}
	if c.refused > 0 {
		b.logger.WarnContext(ctx, "edge: fetches refused", slog.Int("requests", c.refused))
	}
}
