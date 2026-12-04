// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package collector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"nyktus.org/nyktus/internal/dns"
	"nyktus.org/nyktus/internal/edge"
	"nyktus.org/nyktus/internal/platform/config"
	"nyktus.org/nyktus/internal/platform/db"
	"nyktus.org/nyktus/internal/platform/dbtest"
	"nyktus.org/nyktus/internal/platform/schematest"
	"nyktus.org/nyktus/internal/trigger"
)

// testValue is the trigger value of the entries of the testdata of an edge,
// and their reports carry a secret hash of zeros.
const testValue = "abcdefghijklmnopqrstuvwxy2"

func fixedNow() time.Time { return time.Now() }

// logBuffer is a log that several goroutines write.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (l *logBuffer) logger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// fixture holds a migrated database with a honeytoken and a honeypot of the
// entries of the tests, and a pool of the collector's database role.
type fixture struct {
	ownerURL, url string
	owner, pool   *pgxpool.Pool
	log           *logBuffer
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	ownerURL, collectorURL := schematest.Collector(t)
	f := fixture{
		ownerURL: ownerURL, url: collectorURL,
		owner: schematest.Open(t, ownerURL), pool: schematest.Open(t, collectorURL), log: &logBuffer{},
	}
	f.exec(t, `INSERT INTO honeytokens (type, name, severity, trigger_value) VALUES ('web_url', 'h', 'medium', $1)`, testValue)
	f.exec(t, `INSERT INTO honeypots (service, name, severity, secret_hash, secret_sealed, created_at)
VALUES ('ssh', 'p', 'medium', $1, sha256('x'), now() - interval '3 hours')`, make([]byte, sha256.Size))
	return f
}

func (f fixture) exec(t *testing.T, statement string, args ...any) {
	t.Helper()
	if _, err := f.owner.Exec(t.Context(), statement, args...); err != nil {
		t.Fatalf("%s: %v", statement, err)
	}
}

func (f fixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := f.owner.QueryRow(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

func (f fixture) events(t *testing.T) int {
	t.Helper()
	return f.count(t, "SELECT count(*) FROM events")
}

func (f fixture) place(t *testing.T, edgeName string) position {
	t.Helper()
	var p position
	err := f.owner.QueryRow(t.Context(), "SELECT epoch::text, seq FROM edge_cursors WHERE edge = $1", edgeName).Scan(&p.epoch, &p.seq)
	if err != nil {
		t.Fatalf("read place of %s: %v", edgeName, err)
	}
	return p
}

// fakeEdge answers every fetch with the answer that is set.
type fakeEdge struct {
	mu     sync.Mutex
	answer []byte
	after  []string
	srv    *httptest.Server
}

func newFakeEdge(t *testing.T) *fakeEdge {
	t.Helper()
	e := &fakeEdge{}
	e.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.after = append(e.after, r.URL.Query().Get("after"))
		_, _ = w.Write(e.answer)
	}))
	t.Cleanup(e.srv.Close)
	return e
}

func (e *fakeEdge) set(t *testing.T, acked uint64, items ...edge.Item) {
	t.Helper()
	e.setRun(t, testEpoch, acked, items...)
}

func (e *fakeEdge) setRun(t *testing.T, epoch string, acked uint64, items ...edge.Item) {
	t.Helper()
	if items == nil {
		items = []edge.Item{}
	}
	body, err := json.Marshal(edge.Response{Epoch: epoch, Acked: acked, Items: items})
	if err != nil {
		t.Fatal(err)
	}
	e.setBody(body)
}

func (e *fakeEdge) setBody(body []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.answer = body
}

func (e *fakeEdge) fetched() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.after)
}

func (e *fakeEdge) edge() Edge { return Edge{Name: "dmz", URL: e.srv.URL} }

// collector returns a registered Collector for the fake edge.
func (f fixture) collector(t *testing.T, e *fakeEdge) *Collector {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(e.srv.Certificate())
	c := New(Options{Logger: f.log.logger(), DB: f.pool, Edges: []Edge{e.edge()}, Secret: testSecret, RootCAs: roots})
	if err := c.Register(t.Context()); err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	return c
}

// pull pulls once and returns what became of the entries.
func pull(t *testing.T, c *Collector) tally {
	t.Helper()
	var counts tally
	if _, err := c.pull(t.Context(), c.edges[0], &counts); err != nil {
		t.Fatalf("pull() error = %v", err)
	}
	return counts
}

func requestItem(seq uint64, userAgent string) edge.Item {
	return edge.Item{Seq: seq, Request: &edge.Request{
		Values: []string{testValue}, Method: http.MethodGet, ClientIP: "203.0.113.9", UserAgent: userAgent,
	}}
}

func queryItem(seq uint64) edge.Item {
	return edge.Item{Seq: seq, Query: &edge.Query{
		Value: testValue, Zone: "t.example.com", QType: "A", Transport: "udp", Resolver: "192.0.2.53",
	}}
}

func reportItem(body string) edge.Item {
	return edge.Item{Seq: 1, Report: &edge.Report{SecretHash: make([]byte, sha256.Size), Body: []byte(body)}}
}

const (
	sessionBody = `{"version":3,"type":"session","session_id":"0123456789abcdef0123456789abcdef","age_ms":90000,"duration_ms":4200,` +
		`"client_ip":"203.0.113.9","port":22,"attempts":[{"username":"root","password":"typed-by-attacker-qx"}]}`
	heartbeatBody = `{"version":3,"type":"heartbeat"}`
)

// The testdata is what an edge writes, which the tests of the edge compare with
// it, so the collector records every form of it.
func TestPull_RecordsEveryFormThatAnEdgeWrites(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	body, err := fs.ReadFile(os.DirFS("../edge/testdata"), "response.json")
	if err != nil {
		t.Fatal(err)
	}
	e := newFakeEdge(t)
	e.setBody(body)
	c := f.collector(t, e)

	got := pull(t, c)
	if want := (tally{recorded: 4, heartbeats: 1}); got != want {
		t.Errorf("counts = %+v, want %+v", got, want)
	}
	if n := f.count(t, `SELECT count(*) FROM events AS e JOIN event_jobs AS j ON j.event_id = e.id`); n != 4 {
		t.Errorf("events with a job = %d, want 4", n)
	}
	for channel, want := range map[string]int{"http": 2, "dns": 1, "sensor": 1} {
		if n := f.count(t, "SELECT count(*) FROM events WHERE channel = $1", channel); n != want {
			t.Errorf("events of %s = %d, want %d", channel, n, want)
		}
	}
	if n := f.count(t, "SELECT count(*) FROM event_attempts WHERE username = 'root' AND password = 'letmein1'"); n != 1 {
		t.Errorf("attempts = %d, want the one of the report", n)
	}
	if got, want := f.place(t, "dmz"), (position{testEpoch, 5}); got != want {
		t.Errorf("place = %+v, want %+v", got, want)
	}
}

// An event keeps the time the edge received its entry: the age that the edge
// names, cut to an hour, plus what the entry waited at the collector, measured
// with its monotonic clock. The age of a session comes on top.
func TestPull_KeepsTheTimeOfReceipt(t *testing.T) {
	t.Parallel()

	const waited = 7 * time.Minute
	for _, tt := range []struct {
		name  string
		item  edge.Item
		ageMS int64
		want  time.Duration
	}{
		{"a request", requestItem(1, ""), 600_000, 10*time.Minute + waited},
		{"a query", queryItem(1), 600_000, 10*time.Minute + waited},
		{"a session", reportItem(sessionBody), 600_000, 10*time.Minute + waited + 90*time.Second},
		{"a negative age", requestItem(1, ""), -600_000, waited},
		{"an age beyond an hour", requestItem(1, ""), 3 * 3_600_000, time.Hour},
		{"an age that would overflow", requestItem(1, ""), math.MaxInt64, time.Hour},
	} {
		f := newFixture(t)
		e := newFakeEdge(t)
		tt.item.AgeMS = tt.ageMS
		e.set(t, 0, tt.item)
		c := f.collector(t, e)
		// The answer arrived that long before it is recorded.
		c.now = func() time.Time { return time.Now().Add(-waited) }
		if got := pull(t, c); got.recorded != 1 {
			t.Fatalf("%s: counts = %+v", tt.name, got)
		}
		var seconds float64
		if err := f.owner.QueryRow(t.Context(), "SELECT extract(epoch FROM recorded_at - occurred_at) FROM events").Scan(&seconds); err != nil {
			t.Fatal(err)
		}
		got := time.Duration(seconds * float64(time.Second))
		if got < tt.want-time.Second || got > tt.want+30*time.Second {
			t.Errorf("%s: the event occurred %v before it was recorded, want %v", tt.name, got, tt.want)
		}
	}
}

// A heartbeat that waited does not make a honeypot look alive now.
func TestPull_AHeartbeatKeepsTheTimeOfReceipt(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	e := newFakeEdge(t)
	item := reportItem(heartbeatBody)
	item.AgeMS = 1_800_000
	e.set(t, 0, item)
	pull(t, f.collector(t, e))
	if n := f.count(t, `SELECT count(*) FROM honeypots
WHERE last_seen_at BETWEEN now() - interval '31 minutes' AND now() - interval '29 minutes'`); n != 1 {
		t.Error("the honeypot was not last seen when the heartbeat arrived")
	}
}

// An address is recorded in the form that the trigger records: an edge chooses
// any zone it likes.
func TestPull_RecordsAddressesAsTheTriggerDoes(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	e := newFakeEdge(t)
	mapped := requestItem(1, "")
	mapped.Request.ClientIP = "::ffff:203.0.113.9"
	zoned := queryItem(2)
	zoned.Query.Resolver = "fe80::1%any-text"
	e.set(t, 0, mapped, zoned)
	if got := pull(t, f.collector(t, e)); got.recorded != 2 {
		t.Fatalf("counts = %+v", got)
	}
	for channel, want := range map[string]netip.Addr{"http": netip.MustParseAddr("203.0.113.9"), "dns": netip.MustParseAddr("fe80::1")} {
		var got netip.Addr
		if err := f.owner.QueryRow(t.Context(), "SELECT client_ip FROM events WHERE channel = $1", channel).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("address of %s = %v, want %v", channel, got, want)
		}
	}
}

// An entry that is at fault itself is skipped and logged without its content,
// and neither holds up the others nor is fetched again.
func TestPull_SkipsAnEntryThatIsAtFaultItself(t *testing.T) {
	t.Parallel()

	const content = "content-of-the-entry-qx"
	form := requestItem(1, "")
	form.Request.Values = []string{content}
	address := requestItem(1, "")
	address.Request.ClientIP = content
	resolver := queryItem(1)
	resolver.Query.Resolver = content
	zone := queryItem(1)
	zone.Query.Zone = content
	two := requestItem(1, "")
	two.Query = queryItem(1).Query
	shortHash := reportItem(heartbeatBody)
	shortHash.Report.SecretHash = []byte("short")
	for _, tt := range []struct {
		name   string
		item   edge.Item
		reason string
	}{
		{"a value of another form", form, "invalid request: value"},
		{"a zone of another form", zone, "invalid query: zone"},
		{"an unreadable client address", address, errAddress.Error()},
		{"an unreadable resolver address", resolver, errAddress.Error()},
		{"no kind", edge.Item{Seq: 1}, errKind.Error()},
		{"two kinds", two, errKind.Error()},
		{"a short secret hash", shortHash, errReport.Error()},
		{"a report that does not decode", reportItem(`{"version":3,"type":"` + content + `"}`), errReport.Error()},
		// Valid but for its size.
		{"a report that the trigger would not read", reportItem(heartbeatBody + strings.Repeat(" ", trigger.MaxReportBytes)), errReport.Error()},
		{"bad data for the database", requestItem(1, "refuse-as-data"), "refused by the database: SQLSTATE 22023"},
		{"a violated constraint", requestItem(1, "refuse-by-check"), "refused by the database: SQLSTATE 23514 events_test_check"},
	} {
		f := newFixture(t)
		// Stands for whatever the database refuses of an entry that passed the
		// checks before.
		f.exec(t, `ALTER TABLE events ADD CONSTRAINT events_test_check CHECK (user_agent IS DISTINCT FROM 'refuse-by-check')`)
		f.exec(t, `CREATE FUNCTION test_refuse() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	IF NEW.user_agent = 'refuse-as-data' THEN RAISE EXCEPTION 'refused' USING ERRCODE = 'invalid_parameter_value'; END IF;
	RETURN NEW;
END $$`)
		f.exec(t, `CREATE TRIGGER test_refuse BEFORE INSERT ON events FOR EACH ROW EXECUTE FUNCTION test_refuse()`)

		e := newFakeEdge(t)
		after := requestItem(2, "after")
		e.set(t, 0, tt.item, after)
		got := pull(t, f.collector(t, e))
		if want := (tally{recorded: 1, skipped: 1, reason: got.reason}); got != want || !strings.HasSuffix(got.reason, tt.reason) {
			t.Errorf("%s: counts = %+v, want one recorded and one skipped for %q", tt.name, got, tt.reason)
		}
		if n := f.count(t, "SELECT count(*) FROM events WHERE user_agent = 'after'"); n != 1 || f.events(t) != 1 {
			t.Errorf("%s: %d events, %d of the entry after; want that one only", tt.name, f.events(t), n)
		}
		if p := f.place(t, "dmz"); p.seq != 2 {
			t.Errorf("%s: place = %d, want 2", tt.name, p.seq)
		}
		if strings.Contains(got.reason, content) || strings.Contains(f.log.String(), content) {
			t.Errorf("%s: the content of the entry reached the log: %q", tt.name, got.reason)
		}
	}
}

// Any other failure records nothing, so that a missing grant does not drop what
// the edge holds, which sends it again.
func TestPull_RecordsNothingOfABatchThatFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	e := newFakeEdge(t)
	e.set(t, 0, requestItem(1, ""), queryItem(2))
	c := f.collector(t, e)
	f.exec(t, "REVOKE EXECUTE ON FUNCTION "+dns.RecordFunction+" FROM nyktus_collector")
	var counts tally
	if _, err := c.pull(t.Context(), c.edges[0], &counts); err == nil || !strings.Contains(err.Error(), "entry 2") {
		t.Fatalf("pull() error = %v, want the failure of entry 2", err)
	}
	if counts != (tally{}) || f.events(t) != 0 || f.place(t, "dmz") != (position{epoch: noEpoch}) {
		t.Errorf("counts %+v, %d events, place %+v; want nothing", counts, f.events(t), f.place(t, "dmz"))
	}

	f.exec(t, "GRANT EXECUTE ON FUNCTION "+dns.RecordFunction+" TO nyktus_collector")
	if got := pull(t, c); got.recorded != 2 {
		t.Errorf("counts = %+v, want both recorded", got)
	}
	// The edge was asked from the start again: nothing had been released.
	if got := e.fetched(); !slices.Equal(got, []string{"", ""}) {
		t.Errorf("fetched after %q, want the start twice", got)
	}
}

// What someone else released with the secret is gone. It is reported once, and
// so is a restart of the edge, which loses what was not fetched.
func TestPull_ReportsEntriesReleasedBySomeoneElse(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	const released, restarted = "entries released by someone else", "edge restarted"
	e := newFakeEdge(t)
	c := f.collector(t, e)
	check := func(step string, wantReleased, wantRestarted int, wantPlace position) {
		t.Helper()
		pull(t, c)
		if got := strings.Count(f.log.String(), released); got != wantReleased {
			t.Errorf("%s: %d reports of released entries, want %d", step, got, wantReleased)
		}
		if got := strings.Count(f.log.String(), restarted); got != wantRestarted {
			t.Errorf("%s: %d reports of a restart, want %d", step, got, wantRestarted)
		}
		if got := f.place(t, "dmz"); got != wantPlace {
			t.Errorf("%s: place = %+v, want %+v", step, got, wantPlace)
		}
	}

	// Numbers that are not consecutive are no sign of it.
	e.set(t, 0, requestItem(3, ""))
	check("a first fetch", 0, 0, position{testEpoch, 3})
	e.set(t, 3, requestItem(9, ""))
	check("released up to the place", 0, 0, position{testEpoch, 9})
	e.set(t, 20)
	check("released beyond the place", 1, 0, position{testEpoch, 20})
	check("the same again", 1, 0, position{testEpoch, 20})
	if got := e.fetched(); got[len(got)-1] != testEpoch+":20" {
		t.Errorf("fetched after %q, want the released number", got[len(got)-1])
	}

	const next, third = "11111111-2222-4333-8444-555555555555", "22222222-3333-4444-8555-666666666666"
	e.setRun(t, next, 0, requestItem(1, ""))
	check("a restart", 1, 1, position{next, 1})
	e.setRun(t, third, 4)
	check("a restart that someone else fetched from", 2, 2, position{third, 4})
	if !strings.Contains(f.log.String(), `"recorded_up_to":9,"released_up_to":20`) {
		t.Errorf("log = %s, want both numbers", f.log.String())
	}
}

// Without a place on the edge, such as after a renaming, what was released
// before is no sign of someone else, so it is no alarm.
func TestPull_WarnsOnlyOfEntriesReleasedBeforeTheFirstFetch(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	e := newFakeEdge(t)
	e.set(t, 8, requestItem(9, ""))
	pull(t, f.collector(t, e))
	out := f.log.String()
	if !strings.Contains(out, `"level":"WARN","msg":"collector: entries were released before the first fetch","edge":"dmz","released_up_to":8`) ||
		strings.Contains(out, `"level":"ERROR"`) || strings.Contains(out, "edge restarted") {
		t.Errorf("log = %s, want a warning only", out)
	}
	if got := f.place(t, "dmz"); got != (position{testEpoch, 9}) {
		t.Errorf("place = %+v", got)
	}
}

// A report of a later version comes from an edge that is newer than the
// collector. Skipping it would lose it, so the place stops before it: what
// precedes it is recorded, and the edge keeps it with what follows.
func TestPull_KeepsAReportOfALaterVersionOnTheEdge(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	later := reportItem(`{"version":4,"type":"heartbeat"}`)
	later.Seq = 2
	e := newFakeEdge(t)
	e.set(t, 0, requestItem(1, ""), later, requestItem(3, ""))
	c := f.collector(t, e)
	var counts tally
	if _, err := c.pull(t.Context(), c.edges[0], &counts); !errors.Is(err, errNewerEdge) {
		t.Fatalf("pull() error = %v, want errNewerEdge", err)
	}
	if counts != (tally{recorded: 1}) || f.events(t) != 1 || f.place(t, "dmz") != (position{testEpoch, 1}) {
		t.Errorf("counts %+v, %d events, place %+v; want what precedes", counts, f.events(t), f.place(t, "dmz"))
	}

	// At the head, nothing is written, so that the edge shows as stale.
	f.exec(t, "ALTER TABLE edge_cursors DISABLE TRIGGER edge_cursors_move")
	f.exec(t, "UPDATE edge_cursors SET pulled_at = now() - interval '1 hour'")
	f.exec(t, "ALTER TABLE edge_cursors ENABLE TRIGGER edge_cursors_move")
	e.set(t, 1, later, requestItem(3, ""))
	counts = tally{}
	if _, err := c.pull(t.Context(), c.edges[0], &counts); !errors.Is(err, errNewerEdge) {
		t.Fatalf("pull() error = %v, want errNewerEdge", err)
	}
	if counts != (tally{}) || f.events(t) != 1 || f.place(t, "dmz") != (position{testEpoch, 1}) ||
		f.count(t, "SELECT count(*) FROM edge_cursors WHERE pulled_at > now() - interval '59 minutes'") != 0 {
		t.Errorf("counts %+v, %d events, place %+v; want nothing written", counts, f.events(t), f.place(t, "dmz"))
	}

	// A version that no server of this time accepts is the entry's own fault.
	older := reportItem(`{"version":1,"type":"heartbeat"}`)
	older.Seq = 2
	e.set(t, 1, older, requestItem(3, ""))
	if got := pull(t, c); got.recorded != 1 || got.skipped != 1 {
		t.Errorf("counts = %+v, want one recorded and one skipped", got)
	}
}

// A transaction records at most as many entries as PostgreSQL keeps savepoints
// cheaply; the place stops there, so that the edge sends the rest again.
func TestPull_RecordsALongAnswerInParts(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	var items []edge.Item
	for n := range uint64(maxBatch + 2) {
		items = append(items, requestItem(n+1, ""))
	}
	e := newFakeEdge(t)
	e.set(t, 0, items...)
	c := f.collector(t, e)
	if got := pull(t, c); got.recorded != maxBatch || f.place(t, "dmz") != (position{testEpoch, maxBatch}) {
		t.Fatalf("counts = %+v, place %+v; want %d", got, f.place(t, "dmz"), maxBatch)
	}
	// The edge released what was asked for and sends what is left.
	e.set(t, maxBatch, items[maxBatch:]...)
	if got := pull(t, c); got.recorded != 2 || f.events(t) != maxBatch+2 {
		t.Errorf("counts = %+v, %d events; want the rest", got, f.events(t))
	}
	if maxBatch > 64 {
		t.Errorf("maxBatch = %d, beyond the subtransactions that PostgreSQL keeps cheaply", maxBatch)
	}
}

// Each fetch sets the time of the last one, also without entries.
func TestPull_SetsTheTimeOfTheLastFetch(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	e := newFakeEdge(t)
	c := f.collector(t, e)
	e.set(t, 0)
	if n := f.count(t, "SELECT count(*) FROM edge_cursors WHERE pulled_at = '-infinity'"); n != 1 {
		t.Error("an edge that was never fetched from has a time of a fetch")
	}
	for range 2 {
		f.exec(t, "ALTER TABLE edge_cursors DISABLE TRIGGER edge_cursors_move")
		f.exec(t, "UPDATE edge_cursors SET pulled_at = now() - interval '1 hour'")
		f.exec(t, "ALTER TABLE edge_cursors ENABLE TRIGGER edge_cursors_move")
		pull(t, c)
		if n := f.count(t, "SELECT count(*) FROM edge_cursors WHERE pulled_at > now() - interval '1 minute'"); n != 1 {
			t.Error("a fetch without entries did not set its time")
		}
	}
}

// waitForLockWaiter returns once a session of the database waits for a lock.
func (f fixture) waitForLockWaiter(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for f.count(t, `SELECT count(*) FROM pg_stat_activity
WHERE datname = current_database() AND wait_event_type = 'Lock'`) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("nobody waits for a lock")
		}
	}
}

// Two collectors can fetch the same entries. The place is locked while a batch
// is recorded, and whoever finds it moved records nothing, so that every entry
// is recorded once and neither takes the other for someone else.
func TestPull_DiscardsWhatAnotherCollectorRecorded(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	e := newFakeEdge(t)
	e.set(t, 0, requestItem(1, ""))
	c := f.collector(t, e)

	other, err := f.owner.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := other.Exec(t.Context(), "SELECT FROM edge_cursors WHERE edge = 'dmz' FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	var counts tally
	done := make(chan error, 1)
	go func() {
		_, err := c.pull(t.Context(), c.edges[0], &counts)
		done <- err
	}()
	f.waitForLockWaiter(t)
	if _, err := other.Exec(t.Context(), "UPDATE edge_cursors SET epoch = $1, seq = 1 WHERE edge = 'dmz'", testEpoch); err != nil {
		t.Fatal(err)
	}
	if err := other.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("pull() error = %v", err)
	}
	if counts != (tally{}) || f.events(t) != 0 {
		t.Errorf("counts %+v, %d events; want the answer discarded", counts, f.events(t))
	}
	if out := f.log.String(); !strings.Contains(out, "another collector recorded first") || strings.Contains(out, "released by someone else") {
		t.Errorf("log = %s", out)
	}
}

// A stop does not drop what was fetched: its recording runs to its end.
func TestRun_RecordsWhatWasFetchedBeforeItStops(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	e := newFakeEdge(t)
	e.set(t, 0, requestItem(1, ""))
	c := f.collector(t, e)
	other, err := f.owner.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := other.Exec(t.Context(), "SELECT FROM edge_cursors WHERE edge = 'dmz' FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()
	f.waitForLockWaiter(t)
	cancel()
	if err := other.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run() did not return")
	}
	if f.events(t) != 1 {
		t.Errorf("events = %d, want the fetched one", f.events(t))
	}
	// The counts are logged when it stops.
	if !strings.Contains(f.log.String(), `"msg":"collector: entries","edge":"dmz","recorded":1`) {
		t.Errorf("log = %s, want the counts", f.log.String())
	}
}

// A failed pull is repeated after a wait that doubles up to its bound, and an
// edge that answers at once without entries is not asked in a tight loop.
func TestRun_WaitsBetweenPulls(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	e := newFakeEdge(t)
	c := f.collector(t, e)
	c.now = func() time.Time { return time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC) }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var waits []time.Duration
	fired := make(chan time.Time)
	close(fired)
	c.after = func(d time.Duration) <-chan time.Time {
		waits = append(waits, d)
		switch len(waits) {
		case 7:
			e.set(t, 0)
		case 8:
			e.setBody([]byte("<html>"))
		case 9:
			// After the entry, the answer repeats it, which is refused: its
			// number is not beyond the place anymore.
			e.set(t, 0, requestItem(1, ""))
		case 10:
			cancel()
		}
		return fired
	}
	e.setBody([]byte("<html>"))
	c.Run(ctx)

	s := time.Second
	want := []time.Duration{s, 2 * s, 4 * s, 8 * s, 16 * s, 30 * s, 30 * s, idleInterval, s, s}
	if !slices.Equal(waits, want) {
		t.Errorf("waits = %v, want %v", waits, want)
	}
	if !strings.Contains(f.log.String(), `"msg":"collector: pulling failed"`) || strings.Contains(f.log.String(), testSecret) {
		t.Errorf("log = %s, want the failure without the secret", f.log.String())
	}
}

func TestRegister_KeepsAPlaceThatIsThere(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	f.exec(t, "INSERT INTO edge_cursors (edge, epoch, seq) VALUES ('dmz', $1, 7)", testEpoch)
	c := New(Options{
		Logger: f.log.logger(), DB: f.pool, Secret: testSecret,
		Edges: []Edge{{Name: "dmz", URL: "https://a"}, {Name: "dns", URL: "https://b"}},
	})
	for range 2 {
		if err := c.Register(t.Context()); err != nil {
			t.Fatalf("Register() error = %v", err)
		}
	}
	if got := f.place(t, "dmz"); got != (position{testEpoch, 7}) {
		t.Errorf("place of dmz = %+v, want it unchanged", got)
	}
	if got := f.place(t, "dns"); got != (position{epoch: noEpoch}) {
		t.Errorf("place of dns = %+v, want the start", got)
	}
}

// A place that the operator removed, such as of an edge that was given up and
// is still configured, is stored again.
func TestPull_StoresARemovedPlaceAgain(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	e := newFakeEdge(t)
	e.set(t, 0, requestItem(1, ""))
	c := f.collector(t, e)
	f.exec(t, "DELETE FROM edge_cursors")
	if got := pull(t, c); got.recorded != 1 {
		t.Errorf("counts = %+v, want the entry recorded", got)
	}
	if got := f.place(t, "dmz"); got != (position{testEpoch, 1}) {
		t.Errorf("place = %+v", got)
	}
}

// The configuration accepts exactly the names that the database stores.
func TestRegister_TakesEveryNameThatTheConfigurationAccepts(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	for _, name := range []string{
		"a", "9", "dmz-1", "a--b", strings.Repeat("a", 63), strings.Repeat("a", 64), "-a", "a-", "A", "a_b", "a.b", "a b",
	} {
		_, configErr := config.LoadServe(config.Source{Getenv: func(key string) string {
			return map[string]string{
				"NYKTUS_COLLECTOR_DATABASE_URL": "postgres://c@db/n", "NYKTUS_COLLECTOR_EDGES": name + "=https://edge",
				"NYKTUS_COLLECTOR_EDGE_SECRET": testSecret,
			}[key]
		}}, []config.Role{config.RoleCollector})
		dbErr := register(t.Context(), f.pool, name)
		if (configErr == nil) != (dbErr == nil) {
			t.Errorf("name %q: configuration %v, database %v", name, configErr, dbErr)
		}
	}
}

func TestCheckPrivileges(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	if err := CheckPrivileges(t.Context(), f.pool); err != nil {
		t.Errorf("CheckPrivileges(collector) = %v, want nil", err)
	}
	for suffix, role := range map[string]string{"trigger": schematest.TriggerRole, "console": schematest.ConsoleRole} {
		_, url := dbtest.Role(t, f.ownerURL, suffix, "IN ROLE "+pgx.Identifier{role}.Sanitize())
		err := CheckPrivileges(t.Context(), schematest.Open(t, url))
		if !errors.Is(err, db.ErrRolePrivileges) || !strings.Contains(err.Error(), "cannot execute") {
			t.Errorf("CheckPrivileges(%s) = %v, want ErrRolePrivileges", role, err)
		}
	}
	_, url := dbtest.Role(t, f.ownerURL, "both", "IN ROLE "+pgx.Identifier{schematest.CollectorRole}.Sanitize()+", "+pgx.Identifier{schematest.TriggerRole}.Sanitize())
	if err := CheckPrivileges(t.Context(), schematest.Open(t, url)); !errors.Is(err, db.ErrRolePrivileges) {
		t.Errorf("CheckPrivileges(collector and trigger) = %v, want ErrRolePrivileges", err)
	}
}

// What a real edge buffered is recorded once, also when the collector stops
// after it committed and before the edge learned of it, and the edge then holds
// nothing of it anymore.
func TestRun_RecordsWhatAnEdgeBuffered(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	var edgeLog logBuffer
	buffer := edge.New(edgeLog.logger(), edge.MinBufferBytes)
	buffered := func(body string) {
		t.Helper()
		r, err := trigger.DecodeReport([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		hash := make([]byte, sha256.Size)
		if r.Heartbeat != nil {
			_, err = buffer.Trigger().RecordHeartbeat(t.Context(), hash, *r.Heartbeat)
		} else {
			_, err = buffer.Trigger().RecordSession(t.Context(), hash, *r.Session)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	first := trigger.Request{Values: []string{testValue}, Method: http.MethodGet}
	if _, err := buffer.Trigger().Record(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	if _, err := buffer.DNS().Record(t.Context(), dns.Query{Value: testValue, Zone: "t.example.com", QType: "A", Transport: "udp"}); err != nil {
		t.Fatal(err)
	}

	certificates := httptest.NewTLSServer(nil)
	certificate, leaf := certificates.TLS.Certificates[0], certificates.Certificate()
	certificates.Close()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	secret, hash := edge.NewSecret()
	edgeCtx, stopEdge := context.WithCancel(t.Context())
	defer stopEdge()
	stopped, served := make(chan struct{}), make(chan error, 1)
	go func() {
		served <- buffer.Serve(edgeCtx, edge.ServeOptions{Listener: listener, Certificate: certificate, SecretHash: hash, Stopped: stopped})
	}()
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	e := Edge{Name: "dmz", URL: "https://" + listener.Addr().String()}
	newCollector := func() *Collector {
		c := New(Options{Logger: f.log.logger(), DB: f.pool, Edges: []Edge{e}, Secret: secret, RootCAs: roots})
		if err := c.Register(t.Context()); err != nil {
			t.Fatal(err)
		}
		return c
	}

	// The first collector records and is gone before it asks again.
	if got := pull(t, newCollector()); got.recorded != 2 {
		t.Fatalf("counts = %+v", got)
	}
	buffered(sessionBody)
	buffered(heartbeatBody)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		newCollector().Run(ctx)
		close(done)
	}()
	deadline := time.After(10 * time.Second)
	for f.place(t, "dmz").seq != 4 {
		select {
		case <-deadline:
			t.Fatalf("place = %+v, log %s", f.place(t, "dmz"), f.log.String())
		case <-time.After(10 * time.Millisecond):
		}
	}
	// The edge stops once the collector has asked for what is left.
	close(stopped)
	stopEdge()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("Serve() error = %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the edge did not stop")
	}
	cancel()
	<-done

	if n := f.events(t); n != 3 {
		t.Errorf("events = %d, want the request, the query and the session once", n)
	}
	if strings.Contains(edgeLog.String(), "entries lost on stop") {
		t.Errorf("the edge still held entries: %s", edgeLog.String())
	}
	out := f.log.String()
	if strings.Contains(out, secret) || strings.Contains(out, "typed-by-attacker-qx") || strings.Contains(out, testValue) ||
		strings.Contains(out, "released by someone else") {
		t.Errorf("log = %s", out)
	}
}
