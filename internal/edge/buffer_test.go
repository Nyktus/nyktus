// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package edge

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"nyktus.org/nyktus/internal/dns"
	"nyktus.org/nyktus/internal/trigger"
)

const (
	value     = "abcdefghijklmnopqrstuvwxy2"
	sessionID = "0123456789abcdef0123456789abcdef"
	// canary stands for what an attacker typed; it must reach no log.
	canary = "canary-of-an-attacker"
)

// syncBuffer is a log that several goroutines write to.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// clock is the time of a Buffer under test.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newBuffer(size int) (*Buffer, *clock, *syncBuffer) {
	log := &syncBuffer{}
	b := New(slog.New(slog.NewJSONHandler(log, nil)), size)
	c := &clock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	b.now = c.Now
	return b, c, log
}

func request() trigger.Request {
	return trigger.Request{Values: []string{value}, Method: "GET", ClientIP: netip.MustParseAddr("203.0.113.9")}
}

func largeRequest() trigger.Request {
	r := request()
	r.Method = "POST"
	r.Body = strings.Repeat("a", 4096)
	return r
}

func query() dns.Query {
	return dns.Query{Value: value, Zone: "t.example.com", QType: "A", Transport: "udp", Resolver: netip.MustParseAddr("192.0.2.53")}
}

func secretHash(i int) []byte {
	return trigger.SecretHash(fmt.Sprintf("secret %d", i))
}

func session(body string) trigger.Session {
	return trigger.Session{ID: sessionID, Raw: []byte(body)}
}

func heartbeat(body string) trigger.Heartbeat { return trigger.Heartbeat{Raw: []byte(body)} }

func queue(t *testing.T, b *Buffer, r trigger.Request) trigger.Outcome {
	t.Helper()
	res, err := b.Trigger().Record(t.Context(), r)
	if err != nil {
		t.Fatalf("Record() error = %v", err)
	}
	return res.Outcome
}

func queueQuery(t *testing.T, b *Buffer, q dns.Query) dns.Outcome {
	t.Helper()
	res, err := b.DNS().Record(t.Context(), q)
	if err != nil {
		t.Fatalf("Record() error = %v", err)
	}
	return res.Outcome
}

func queueSession(t *testing.T, b *Buffer, body string) trigger.ReportOutcome {
	t.Helper()
	res, err := b.Trigger().RecordSession(t.Context(), secretHash(0), session(body))
	if err != nil {
		t.Fatalf("RecordSession() error = %v", err)
	}
	return res.Outcome
}

func queueHeartbeat(t *testing.T, b *Buffer, hash []byte, body string) trigger.ReportOutcome {
	t.Helper()
	res, err := b.Trigger().RecordHeartbeat(t.Context(), hash, heartbeat(body))
	if err != nil {
		t.Fatalf("RecordHeartbeat() error = %v", err)
	}
	return res.Outcome
}

// entries returns what waits, in the order of the numbers.
func entries(b *Buffer) []*entry {
	b.mu.Lock()
	defer b.mu.Unlock()
	var all []*entry
	for el := b.entries.Front(); el != nil; el = el.Next() {
		all = append(all, el.Value.(*entry))
	}
	return all
}

// fill queues until the buffer drops, and returns how many it took.
func fill(t *testing.T, queue func() bool) int {
	t.Helper()
	for n := range MinBufferBytes / entryOverhead {
		if !queue() {
			return n
		}
	}
	t.Fatal("the buffer never became full")
	return 0
}

func TestBuffer_AFullKindDropsTheNewEntryAndLeavesTheOthersTheirRoom(t *testing.T) {
	t.Parallel()

	body := strings.Repeat("x", 60<<10)
	flood := map[string]func(t *testing.T, b *Buffer) bool{
		"requests": func(t *testing.T, b *Buffer) bool {
			t.Helper()
			return queue(t, b, largeRequest()) == trigger.OutcomeQueued
		},
		"queries": func(t *testing.T, b *Buffer) bool {
			t.Helper()
			return queueQuery(t, b, query()) == dns.OutcomeQueued
		},
		"sessions": func(t *testing.T, b *Buffer) bool {
			t.Helper()
			return queueSession(t, b, body) == trigger.ReportQueued
		},
	}
	for name, one := range flood {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, _, _ := newBuffer(MinBufferBytes)
			n := fill(t, func() bool { return one(t, b) })
			held := entries(b)
			if len(held) != n || held[0].seq != 1 {
				t.Errorf("holds %d entries from number %d, want the first %d", len(held), held[0].seq, n)
			}
			for other, queueOther := range flood {
				if other != name && !queueOther(t, b) {
					t.Errorf("a flood of %s leaves no room for %s", name, other)
				}
			}
			if got := queueHeartbeat(t, b, secretHash(1), "{}"); got != trigger.ReportQueued {
				t.Errorf("heartbeat = %s, want queued", got)
			}
		})
	}
}

func TestBuffer_CountsTheContentAndTheOverheadOfEveryEntry(t *testing.T) {
	t.Parallel()

	b, _, _ := newBuffer(MinBufferBytes)
	r := trigger.Request{
		Values: []string{value, "abcdefghijklmnopqrstuvwxy3"}, Method: "POST",
		UserAgent: "ua", Referer: "ref", AcceptLanguage: "de", Body: "body",
	}
	queue(t, b, r)
	queueQuery(t, b, dns.Query{Value: value, Zone: "t.example.com", Prefix: "vpn", QType: "AAAA", Transport: "tcp"})
	queueSession(t, b, "12345")
	queueHeartbeat(t, b, secretHash(1), "12345")

	want := [kinds]int{
		kindReport:  entryOverhead + 5 + 32,
		kindRequest: entryOverhead + 2*26 + 4 + 2 + 3 + 2 + 4,
		kindQuery:   entryOverhead + 26 + 13 + 3 + 4 + 3,
	}
	if b.used != want {
		t.Errorf("used = %v, want %v", b.used, want)
	}
	if err := b.release(b.epoch, 0); err != nil {
		t.Fatal(err)
	}
	b.sent = b.last
	if err := b.release(b.epoch, b.last); err != nil {
		t.Fatal(err)
	}
	if b.used != [kinds]int{} || len(b.heartbeats) != 0 || b.entries.Len() != 0 {
		t.Errorf("after the release: used = %v, %d heartbeats, %d entries", b.used, len(b.heartbeats), b.entries.Len())
	}
}

func TestBuffer_SharesTheSizeBetweenTheKinds(t *testing.T) {
	t.Parallel()

	b, _, _ := newBuffer(DefaultBufferBytes)
	want := [kinds]int{kindReport: 32 << 20, kindRequest: 24 << 20, kindQuery: 8 << 20}
	if b.limit != want {
		t.Errorf("limit = %v, want %v", b.limit, want)
	}
}

func TestNew_RefusesASizeOutOfBounds(t *testing.T) {
	t.Parallel()

	for _, size := range []int{MinBufferBytes - 1, MaxBufferBytes + 1} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("New(%d) did not panic", size)
				}
			}()
			newBuffer(size)
		}()
	}
}

func TestBuffer_DropsEntriesAfterAnHour(t *testing.T) {
	t.Parallel()

	b, c, log := newBuffer(MinBufferBytes)
	queue(t, b, request())
	c.advance(time.Hour)
	if n, _ := b.len(); n != 1 {
		t.Fatalf("after an hour: %d entries, want 1", n)
	}
	c.advance(time.Nanosecond)
	if n, _ := b.len(); n != 0 {
		t.Fatalf("after more than an hour: %d entries, want 0", n)
	}
	b.flush(t.Context())
	if !strings.Contains(log.String(), `"reason":"too_old","entries":1`) {
		t.Errorf("log = %s, want the dropped entry counted as too_old", log)
	}
}

func TestBuffer_EntriesThatAreTooOldMakeRoom(t *testing.T) {
	t.Parallel()

	b, c, _ := newBuffer(MinBufferBytes)
	fill(t, func() bool { return queue(t, b, largeRequest()) == trigger.OutcomeQueued })
	c.advance(time.Hour + time.Nanosecond)
	if got := queue(t, b, largeRequest()); got != trigger.OutcomeQueued {
		t.Errorf("Record() = %s, want queued", got)
	}
}

func TestBuffer_KeepsTheTimeOfArrival(t *testing.T) {
	t.Parallel()

	b, c, _ := newBuffer(MinBufferBytes)
	earlier := c.Now().Add(-time.Minute)
	r, q, s, h := request(), query(), session("{}"), heartbeat("{}")
	r.ReceivedAt, q.ReceivedAt, s.ReceivedAt, h.ReceivedAt = earlier, earlier, earlier, earlier
	queue(t, b, r)
	queueQuery(t, b, q)
	if _, err := b.Trigger().RecordSession(t.Context(), secretHash(0), s); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Trigger().RecordHeartbeat(t.Context(), secretHash(0), h); err != nil {
		t.Fatal(err)
	}
	queue(t, b, request())
	for i, e := range entries(b) {
		want := earlier
		if i == 4 {
			want = c.Now()
		}
		if !e.arrived.Equal(want) {
			t.Errorf("entry %d arrived %s, want %s", e.seq, e.arrived, want)
		}
	}
}

// The oldest keeps its place in the queue, so that a secret is heard from
// however often a newer heartbeat arrives.
func TestBuffer_KeepsTheOldestAndTheNewestHeartbeatOfASecret(t *testing.T) {
	t.Parallel()

	b, c, _ := newBuffer(MinBufferBytes)
	bodies := func() []string {
		var all []string
		for _, e := range entries(b) {
			all = append(all, string(e.report.body))
		}
		return all
	}
	for _, h := range []struct {
		secret int
		body   string
	}{{1, "first"}, {2, "other"}, {1, "second"}, {1, "third"}} {
		queueHeartbeat(t, b, secretHash(h.secret), h.body)
	}
	if got, want := bodies(), []string{"first", "other", "third"}; !slices.Equal(got, want) {
		t.Fatalf("holds %v, want %v", got, want)
	}

	// Once the oldest has been fetched, the newest keeps its place.
	b.sent = b.last
	if err := b.release(b.epoch, 1); err != nil {
		t.Fatal(err)
	}
	queueHeartbeat(t, b, secretHash(1), "fourth")
	queueHeartbeat(t, b, secretHash(1), "fifth")
	if got, want := bodies(), []string{"other", "third", "fifth"}; !slices.Equal(got, want) {
		t.Errorf("holds %v, want %v", got, want)
	}

	c.advance(time.Hour + time.Nanosecond)
	if n, _ := b.len(); n != 0 || len(b.heartbeats) != 0 {
		t.Errorf("after an hour: %d entries, %d secrets", n, len(b.heartbeats))
	}
}

func TestBuffer_BoundsTheHeartbeatsByNumberAndSize(t *testing.T) {
	t.Parallel()

	b, _, log := newBuffer(MinBufferBytes)
	if got := queueHeartbeat(t, b, secretHash(0), strings.Repeat(" ", maxHeartbeatBytes+1)); got != trigger.ReportDropped {
		t.Errorf("a padded heartbeat = %s, want dropped", got)
	}
	for i := range maxHeartbeats {
		if got := queueHeartbeat(t, b, secretHash(i), strings.Repeat(" ", maxHeartbeatBytes)); got != trigger.ReportQueued {
			t.Fatalf("heartbeat %d = %s, want queued", i, got)
		}
	}
	if got := queueHeartbeat(t, b, secretHash(maxHeartbeats), "{}"); got != trigger.ReportDropped {
		t.Errorf("a heartbeat of one secret too many = %s, want dropped", got)
	}
	if got := queueHeartbeat(t, b, secretHash(0), "{}"); got != trigger.ReportQueued {
		t.Errorf("a heartbeat of a secret that waits = %s, want queued", got)
	}
	// A full table of heartbeats leaves the sessions their room.
	if got := queueSession(t, b, "{}"); got != trigger.ReportQueued {
		t.Errorf("a session = %s, want queued", got)
	}
	b.flush(t.Context())
	for _, want := range []string{`"reason":"too_large","entries":1`, `"reason":"full","entries":1`} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("log lacks %s", want)
		}
	}
}

// The strings of a handler may be slices of a whole path or header, which would
// stay in memory beyond what the buffer counts.
func TestBuffer_HoldsCopiesOfWhatItIsGiven(t *testing.T) {
	t.Parallel()

	b, _, _ := newBuffer(MinBufferBytes)
	own := strings.Clone
	r := trigger.Request{
		Values: []string{own(value)}, Method: own("POST"), UserAgent: own("ua"), Referer: own("ref"),
		AcceptLanguage: own("de"), Body: own("body"),
	}
	q := dns.Query{Value: own(value), Zone: own("t.example.com"), Prefix: own("vpn"), QType: own("A"), Transport: own("udp")}
	given := []string{r.Values[0], r.Method, r.UserAgent, r.Referer, r.AcceptLanguage, r.Body, q.Value, q.Zone, q.Prefix, q.QType, q.Transport}
	values := r.Values
	body := []byte("report")
	queue(t, b, r)
	queueQuery(t, b, q)
	if _, err := b.Trigger().RecordSession(t.Context(), secretHash(0), trigger.Session{Raw: body}); err != nil {
		t.Fatal(err)
	}
	values[0] = "changed"
	body[0] = 'R'

	held := entries(b)
	hr, hq := held[0].request, held[1].query
	kept := []string{hr.Values[0], hr.Method, hr.UserAgent, hr.Referer, hr.AcceptLanguage, hr.Body, hq.Value, hq.Zone, hq.Prefix, hq.QType, hq.Transport}
	for i := range kept {
		if kept[i] != given[i] || unsafe.StringData(kept[i]) == unsafe.StringData(given[i]) { //nolint:gosec // G103: reads the address of a string to prove that it is a copy.
			t.Errorf("string %d = %q is not a copy of %q", i, kept[i], given[i])
		}
	}
	if string(held[2].report.body) != "report" {
		t.Errorf("report = %q, want a copy", held[2].report.body)
	}
}

func TestBuffer_RefusesWhatTheHandlersDoNotBuild(t *testing.T) {
	t.Parallel()

	b, _, _ := newBuffer(MinBufferBytes)
	if _, err := b.Trigger().Record(t.Context(), trigger.Request{Method: "GET"}); !errors.Is(err, trigger.ErrInvalidRequest) {
		t.Errorf("a request without values: error = %v", err)
	}
	if _, err := b.DNS().Record(t.Context(), dns.Query{}); !errors.Is(err, dns.ErrInvalidQuery) {
		t.Errorf("an empty query: error = %v", err)
	}
	for name, call := range map[string]func(hash []byte, raw string) error{
		"session": func(hash []byte, raw string) error {
			_, err := b.Trigger().RecordSession(t.Context(), hash, session(raw))
			return err
		},
		"heartbeat": func(hash []byte, raw string) error {
			_, err := b.Trigger().RecordHeartbeat(t.Context(), hash, heartbeat(raw))
			return err
		},
	} {
		if err := call(secretHash(0), ""); !errors.Is(err, errNoReport) {
			t.Errorf("a %s without its bytes: error = %v", name, err)
		}
		if err := call(secretHash(0)[:31], "{}"); !errors.Is(err, errNoReport) {
			t.Errorf("a %s with a short hash: error = %v", name, err)
		}
	}
	if n, _ := b.len(); n != 0 {
		t.Errorf("%d entries were queued", n)
	}
}

func TestBuffer_LogsCountsOnly(t *testing.T) {
	t.Parallel()

	b, c, log := newBuffer(MinBufferBytes)
	r := largeRequest()
	r.UserAgent, r.Body = canary, canary
	queue(t, b, r)
	queueSession(t, b, `{"password":"`+canary+`"}`)
	queueHeartbeat(t, b, secretHash(0), canary)
	fill(t, func() bool { return queueSession(t, b, strings.Repeat(canary, 1000)) == trigger.ReportQueued })
	b.flush(t.Context())
	c.advance(2 * time.Hour)
	b.flush(t.Context())

	out := log.String()
	for _, secret := range []string{canary, value, "203.0.113.9"} {
		if strings.Contains(out, secret) {
			t.Errorf("log holds %q: %s", secret, out)
		}
	}
	if !strings.Contains(out, `"msg":"edge: entries"`) || !strings.Contains(out, `"reason":"too_old"`) {
		t.Errorf("log = %s, want the counts", out)
	}
	log2 := log.String()
	b.flush(t.Context())
	if log.String() != log2 {
		t.Errorf("an interval without anything was logged")
	}
}

// Run under -race.
func TestBuffer_TakesAndReleasesEntriesAtTheSameTime(t *testing.T) {
	t.Parallel()

	b, _, _ := newBuffer(MinBufferBytes)
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			for j := range 200 {
				_, _ = b.Trigger().Record(t.Context(), request())
				_, _ = b.DNS().Record(t.Context(), query())
				_, _ = b.Trigger().RecordHeartbeat(t.Context(), secretHash((i+j)%7), heartbeat("{}"))
			}
		})
	}
	wg.Go(func() {
		var last uint64
		for range 200 {
			if err := b.release(b.epoch, last); err != nil {
				t.Error(err)
				return
			}
			if _, err := b.answer(); err != nil {
				t.Error(err)
				return
			}
			b.mu.Lock()
			last = b.sent
			b.mu.Unlock()
			b.flush(t.Context())
		}
	})
	wg.Wait()
}
