// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package trigger

import (
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"nyktus.org/nyktus/internal/platform/db"
	"nyktus.org/nyktus/internal/platform/dbtest"
	"nyktus.org/nyktus/internal/platform/schematest"
)

// fixture holds a migrated database, a pool of the owner to set up and inspect
// rows, and a store that connects with the trigger's database role.
type fixture struct {
	ownerURL string
	owner    *pgxpool.Pool
	store    *Store
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	ownerURL, triggerURL := schematest.Trigger(t)
	return fixture{ownerURL: ownerURL, owner: schematest.Open(t, ownerURL), store: NewStore(schematest.Open(t, triggerURL))}
}

// collector returns a store on the same database that connects as a member of
// the collector's group role, which records what an edge buffered through the
// same functions and may pass longer delays.
func (f fixture) collector(t *testing.T) *Store {
	t.Helper()
	_, collectorURL := dbtest.Role(t, f.ownerURL, "collector", "IN ROLE "+pgx.Identifier{schematest.CollectorRole}.Sanitize())
	return NewStore(schematest.Open(t, collectorURL))
}

// honeytoken creates a honeytoken with a new trigger value and returns its
// identifier and value.
func (f fixture) honeytoken(t *testing.T, typ string, enabled bool, redirect *string, techniques []string) (id, value string) {
	t.Helper()
	if techniques == nil {
		techniques = []string{}
	}
	err := f.owner.QueryRow(t.Context(), `
INSERT INTO honeytokens (type, name, enabled, redirect_url, techniques, severity, trigger_value)
VALUES ($1, 'h', $2, $3, $4, 'medium', translate(left(replace(gen_random_uuid()::text, '-', ''), 26), '0189', 'wxyz'))
RETURNING id, trigger_value`, typ, enabled, redirect, techniques).Scan(&id, &value)
	if err != nil {
		t.Fatalf("create honeytoken: %v", err)
	}
	if !isTriggerValue(value) {
		t.Fatalf("created trigger value %q is not one", value)
	}
	return id, value
}

func (f fixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := f.owner.QueryRow(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

func ptr(s string) *string { return &s }

// recordDirectly calls the database function with the trigger's database role
// without the checks of the store, as a compromised trigger could.
func (f fixture) recordDirectly(t *testing.T, values []string, method string) (Outcome, error) {
	t.Helper()
	var outcome Outcome
	err := f.store.q.QueryRow(t.Context(), `
SELECT outcome FROM public.record_honeytoken_request($1, $2, NULL, '', '', '', '', NULL)`, values, method).Scan(&outcome)
	return outcome, err
}

// The trigger refuses to start with a login that can do more than record
// requests, or that cannot record them. db.CheckScope covers every privilege;
// this test checks that the trigger names its own role and functions.
func TestCheckPrivileges(t *testing.T) {
	t.Parallel()

	ownerURL, triggerURL := schematest.Trigger(t)
	if err := CheckPrivileges(t.Context(), schematest.Open(t, triggerURL)); err != nil {
		t.Errorf("CheckPrivileges(trigger) = %v, want nil", err)
	}

	_, consoleURL := dbtest.Role(t, ownerURL, "console", "IN ROLE "+pgx.Identifier{schematest.ConsoleRole}.Sanitize())
	if err := CheckPrivileges(t.Context(), schematest.Open(t, consoleURL)); !errors.Is(err, db.ErrRolePrivileges) || !strings.Contains(err.Error(), "cannot execute") {
		t.Errorf("CheckPrivileges(console) = %v, want ErrRolePrivileges containing %q", err, "cannot execute")
	}
}

func TestStore_RecordsARequestOfAnEnabledHoneytoken(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	id, value := f.honeytoken(t, "web_url", true, ptr("https://wiki.example.com/"), []string{"T1213", "T1083"})
	res, err := f.store.Record(t.Context(), Request{
		Values: []string{value}, Method: http.MethodGet, ClientIP: netip.MustParseAddr("2001:db8::7"),
		UserAgent: "curl/8.0", Referer: "https://intranet.example.com/", AcceptLanguage: "de",
	})
	if err != nil {
		t.Fatalf("Record() error = %v", err)
	}
	if want := (Result{Outcome: OutcomeRecorded, HoneytokenID: id, RedirectURL: "https://wiki.example.com/"}); res != want {
		t.Errorf("Record() = %+v, want %+v", res, want)
	}

	var (
		resourceType, typ, method, userAgent, referer, acceptLanguage string
		resourceID                                                    string
		techniques                                                    []string
		ip                                                            netip.Addr
		jobs                                                          int
	)
	err = f.owner.QueryRow(t.Context(), `
SELECT e.resource_type, e.resource_id, e.honeytoken_type, e.techniques, e.client_ip, e.method, e.user_agent, e.referer,
	e.accept_language, (SELECT count(*) FROM event_jobs AS j WHERE j.event_id = e.id)
FROM events AS e`).Scan(&resourceType, &resourceID, &typ, &techniques, &ip, &method, &userAgent, &referer, &acceptLanguage, &jobs)
	if err != nil {
		t.Fatalf("read event: %v", err)
	}
	if resourceType != "honeytoken" || resourceID != id || typ != "web_url" || !slices.Equal(techniques, []string{"T1213", "T1083"}) ||
		ip != netip.MustParseAddr("2001:db8::7") || method != "GET" || userAgent != "curl/8.0" ||
		referer != "https://intranet.example.com/" || acceptLanguage != "de" || jobs != 1 {
		t.Errorf("event = %s %s %s %v %v %s %q %q %q, %d jobs", resourceType, resourceID, typ, techniques, ip, method,
			userAgent, referer, acceptLanguage, jobs)
	}
}

// A request that an edge answered is recorded later. The event keeps the time
// the request arrived, from how long it waited: a negative delay counts as none,
// and a delay is cut to five minutes for the trigger and to an hour for the
// collector, decided by the login; a login that is also a member of the group
// role of the trigger or the DNS role keeps the five minutes. The trigger records while it
// answers and passes no time of receipt.
func TestStore_KeepsTheTimeOfReceiptWithinTheBoundOfTheCaller(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	collector := f.collector(t)
	_, bothURL := dbtest.Role(t, f.ownerURL, "both", "IN ROLE "+pgx.Identifier{schematest.CollectorRole}.Sanitize()+", "+pgx.Identifier{schematest.TriggerRole}.Sanitize())
	both := NewStore(schematest.Open(t, bothURL))
	_, withDNSURL := dbtest.Role(t, f.ownerURL, "withdns", "IN ROLE "+pgx.Identifier{schematest.CollectorRole}.Sanitize()+", "+pgx.Identifier{schematest.DNSRole}.Sanitize())
	withDNS := NewStore(schematest.Open(t, withDNSURL))

	for _, tt := range []struct {
		name      string
		store     *Store
		received  time.Duration // before now; negative is in the future
		wantDelay time.Duration // how long before writing the event occurred
	}{
		{"trigger while answering", f.store, -1, 0},
		{"trigger now", f.store, 0, 0},
		{"trigger four minutes ago", f.store, 4 * time.Minute, 4 * time.Minute},
		{"trigger ten minutes ago", f.store, 10 * time.Minute, 5 * time.Minute},
		{"trigger negative delay", f.store, -time.Hour, 0},
		{"collector ten minutes ago", collector, 10 * time.Minute, 10 * time.Minute},
		{"collector 59 minutes ago", collector, 59 * time.Minute, 59 * time.Minute},
		{"collector two hours ago", collector, 2 * time.Hour, time.Hour},
		{"collector negative delay", collector, -time.Hour, 0},
		{"collector that is also a trigger", both, 10 * time.Minute, 5 * time.Minute},
		{"collector that is also a DNS role", withDNS, 10 * time.Minute, 5 * time.Minute},
	} {
		id, v := f.honeytoken(t, "web_url", true, nil, nil)
		r := Request{Values: []string{v}, Method: http.MethodGet}
		if tt.received != -1 {
			r.ReceivedAt = time.Now().Add(-tt.received)
		}
		if res, err := tt.store.Record(t.Context(), r); err != nil || res.Outcome != OutcomeRecorded {
			t.Fatalf("%s: Record() = %+v, %v", tt.name, res, err)
		}
		var delay time.Duration
		if err := f.owner.QueryRow(t.Context(), "SELECT recorded_at - occurred_at FROM events WHERE resource_id = $1", id).Scan(&delay); err != nil {
			t.Fatal(err)
		}
		if tt.received == -1 && delay != 0 {
			t.Errorf("%s: event occurred %v before it was written, want at the time of writing", tt.name, delay)
		}
		if diff := delay - tt.wantDelay; diff < -2*time.Second || diff > 2*time.Second {
			t.Errorf("%s: event occurred %v before it was written, want about %v", tt.name, delay, tt.wantDelay)
		}
	}
}

// The limit counts the events within a minute of an event, so that what an edge
// buffered during an outage is limited as it would have been when it arrived,
// in whatever order it is written: the backlogs of two edges with three
// requests a minute over 40 minutes are all recorded, one after the other, a
// hundred of one instant fill it, and a later minute has a budget of its own.
func TestStore_LimitCountsTheMinuteAroundTheEvent(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	collector := f.collector(t)

	id, v := f.honeytoken(t, "web_url", true, nil, nil)
	now := time.Now()
	for edge := range 2 {
		for m := range 40 {
			for range 3 {
				r := Request{Values: []string{v}, Method: http.MethodGet, ReceivedAt: now.Add(-time.Duration(45-m) * time.Minute)}
				if res, err := collector.Record(t.Context(), r); err != nil || res.Outcome != OutcomeRecorded {
					t.Fatalf("edge %d, minute %d: Record() = %+v, %v; want recorded", edge, m, res, err)
				}
			}
		}
	}
	if n := f.count(t, "SELECT count(*) FROM events WHERE resource_id = $1", id); n != 240 {
		t.Errorf("%d events of the backlogs, want 240", n)
	}

	_, v = f.honeytoken(t, "web_url", true, nil, nil)
	at := now.Add(-30 * time.Minute)
	for i := range 101 {
		want := OutcomeRecorded
		if i >= 100 {
			want = OutcomeLimited
		}
		if res, err := collector.Record(t.Context(), Request{Values: []string{v}, Method: http.MethodGet, ReceivedAt: at}); err != nil || res.Outcome != want {
			t.Fatalf("request %d of one minute: Record() = %+v, %v; want %s", i, res, err, want)
		}
	}
	if res, err := f.store.Record(t.Context(), Request{Values: []string{v}, Method: http.MethodGet}); err != nil || res.Outcome != OutcomeRecorded {
		t.Errorf("request of a later minute: Record() = %+v, %v; want recorded", res, err)
	}
}

func TestStore_UnknownAndDisabledValuesAreNotRecorded(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	res, err := f.store.Record(t.Context(), Request{Values: []string{strings.Repeat("a", 26)}, Method: http.MethodGet})
	if err != nil || res != (Result{Outcome: OutcomeUnknown}) {
		t.Errorf("Record(unknown) = %+v, %v; want unknown", res, err)
	}

	// A disabled honeytoken keeps redirecting to its target, so that disabling
	// it changes nothing that a client sees.
	id, value := f.honeytoken(t, "web_url", false, ptr("https://wiki.example.com/"), nil)
	res, err = f.store.Record(t.Context(), Request{Values: []string{value}, Method: http.MethodGet})
	if want := (Result{Outcome: OutcomeDisabled, HoneytokenID: id, RedirectURL: "https://wiki.example.com/"}); err != nil || res != want {
		t.Errorf("Record(disabled) = %+v, %v; want %+v", res, err, want)
	}

	if n := f.count(t, "SELECT count(*) FROM events"); n != 0 {
		t.Errorf("%d events, want none", n)
	}
}

// A flood of requests for one known value must not fill the database. Beyond
// the limit, requests are reported as limited, without an event.
func TestStore_LimitsEventsPerHoneytokenAndMinute(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	id, value := f.honeytoken(t, "web_image", true, nil, nil)
	_, other := f.honeytoken(t, "web_image", true, nil, nil)
	for i := range 102 {
		res, err := f.store.Record(t.Context(), Request{Values: []string{value}, Method: http.MethodGet})
		want := OutcomeRecorded
		if i >= 100 {
			want = OutcomeLimited
		}
		if err != nil || res.Outcome != want || res.HoneytokenID != id {
			t.Errorf("request %d: Record() = %+v, %v; want %s", i, res, err, want)
		}
	}
	// The limit applies per honeytoken.
	if res, err := f.store.Record(t.Context(), Request{Values: []string{other}, Method: http.MethodGet}); err != nil || res.Outcome != OutcomeRecorded {
		t.Errorf("Record(other) = %+v, %v; want recorded", res, err)
	}

	// Events older than a minute no longer count.
	if _, err := f.owner.Exec(t.Context(), "UPDATE events SET occurred_at = occurred_at - interval '61 seconds', recorded_at = recorded_at - interval '61 seconds'"); err != nil {
		t.Fatal(err)
	}
	if res, err := f.store.Record(t.Context(), Request{Values: []string{value}, Method: http.MethodHead}); err != nil || res.Outcome != OutcomeRecorded {
		t.Errorf("Record() after a minute = %+v, %v; want recorded", res, err)
	}
	if n := f.count(t, "SELECT count(*) FROM events WHERE resource_id = $1", id); n != 101 {
		t.Errorf("%d events, want 101", n)
	}
}

// The window of the limit must seek into the index, including in the generic
// plan that PostgreSQL may switch to for the statement in the function.
func TestStore_LimitUsesTheIndex(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	conn, err := f.owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(t.Context(), "SET plan_cache_mode = force_generic_plan"); err != nil {
		t.Fatal(err)
	}
	// The statement as the function runs it, with the identifier as a
	// parameter.
	if _, err := conn.Exec(t.Context(), `
PREPARE recent (uuid, timestamptz) AS
SELECT count(*) FROM (
	SELECT FROM public.events AS e
	WHERE e.resource_id = $1
		AND e.occurred_at > $2 - interval '1 minute'
		AND e.occurred_at < $2 + interval '1 minute'
	LIMIT 100
) AS recent`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(t.Context(), "SET enable_seqscan = off"); err != nil {
		t.Fatal(err)
	}
	rows, err := conn.Query(t.Context(), "EXPLAIN EXECUTE recent (gen_random_uuid(), now())")
	if err != nil {
		t.Fatal(err)
	}
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "Index Cond: ((resource_id = $1) AND (occurred_at > ($2 - '00:01:00'::interval)) AND (occurred_at < ($2 + '00:01:00'::interval)))") {
		t.Errorf("plan does not seek into the index by honeytoken and time:\n%s", plan.String())
	}
}

// An event is never stored without the job that processes it: if the job
// cannot be written, the event is not written either.
func TestStore_EventIsNeverStoredWithoutItsJob(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	_, value := f.honeytoken(t, "web_url", true, nil, nil)
	if _, err := f.store.Record(t.Context(), Request{Values: []string{value}, Method: http.MethodGet}); err != nil {
		t.Fatalf("Record() error = %v", err)
	}
	if _, err := f.owner.Exec(t.Context(), "ALTER TABLE event_jobs ADD CONSTRAINT event_jobs_reject CHECK (false) NOT VALID"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Record(t.Context(), Request{Values: []string{value}, Method: http.MethodGet}); err == nil {
		t.Fatal("Record() succeeded although the job could not be written")
	}

	if n := f.count(t, "SELECT count(*) FROM events"); n != 1 {
		t.Errorf("%d events, want only the one with a job", n)
	}
	if n := f.count(t, "SELECT count(*) FROM events AS e WHERE NOT EXISTS (SELECT FROM event_jobs AS j WHERE j.event_id = e.id)"); n != 0 {
		t.Errorf("%d events without a job", n)
	}
}

// Events are evidence: they keep the type and the techniques of the honeytoken
// as it was when it was requested, and outlive its deletion.
func TestStore_EventsOutliveChangesAndDeletion(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	id, value := f.honeytoken(t, "web_url", true, nil, []string{"T1213"})
	if _, err := f.store.Record(t.Context(), Request{Values: []string{value}, Method: http.MethodGet}); err != nil {
		t.Fatalf("Record() error = %v", err)
	}
	if _, err := f.owner.Exec(t.Context(), "UPDATE honeytokens SET techniques = '{T1083}' WHERE id = $1", id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Exec(t.Context(), "DELETE FROM honeytokens WHERE id = $1", id); err != nil {
		t.Fatalf("delete honeytoken with events: %v", err)
	}
	if n := f.count(t, "SELECT count(*) FROM events WHERE resource_id = $1 AND techniques = '{T1213}' AND honeytoken_type = 'web_url'", id); n != 1 {
		t.Errorf("%d events with the techniques at the time of the request, want 1", n)
	}
}

// The schema accepts what the handler produces from the worst headers a client
// can send: the longest values, made of characters that the handler replaces.
func TestStore_AcceptsWhatTheHandlerProduces(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	_, value := f.honeytoken(t, "web_url", true, nil, nil)
	// The characters that the schema refuses by name, one of each group.
	refused := string([]rune{0x85, 0xad, 0x61c, 0x180e, 0x200b, 0x2028, 0x202e, 0x2066, 0xfeff, 0xfff9, 0xe0041})
	worst := strings.Repeat("\x01\xff\u00e4\U0001F600a"+refused, 1000)
	res, err := f.store.Record(t.Context(), Request{
		Values: []string{value}, Method: http.MethodHead,
		UserAgent:      untrusted(worst, maxUserAgentBytes),
		Referer:        untrusted(worst, maxRefererBytes),
		AcceptLanguage: untrusted(worst, maxAcceptLanguageBytes),
	})
	if err != nil || res.Outcome != OutcomeRecorded {
		t.Errorf("Record() = %+v, %v; want recorded", res, err)
	}
	if n := f.count(t, "SELECT count(*) FROM events WHERE client_ip IS NULL"); n != 1 {
		t.Errorf("%d events without an address, want 1", n)
	}
}

// A POST is recorded with the start of its body. The schema accepts what the
// handler makes of the worst body a client can send: the longest excerpt, made
// of characters that the handler replaces and of multi-byte characters at its
// end. The other methods are not recorded.
func TestStore_RecordsAPostWithItsBody(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	id, value := f.honeytoken(t, "web_url", true, nil, nil)
	refused := string([]rune{0x85, 0xad, 0x61c, 0x180e, 0x200b, 0x2028, 0x202e, 0x2066, 0xfeff, 0xfff9, 0xe0041})
	worst := readBodyExcerpt(strings.NewReader(strings.Repeat("\x01\xff\r\n\t\u00e4\U0001F600a"+refused, 1000)))
	if len(worst) < maxBodyExcerptBytes-4 {
		t.Fatalf("the worst body has %d bytes, want one that fills the excerpt", len(worst))
	}
	res, err := f.store.Record(t.Context(), Request{Values: []string{value}, Method: http.MethodPost, Body: worst})
	if err != nil || res.Outcome != OutcomeRecorded || res.HoneytokenID != id {
		t.Fatalf("Record() = %+v, %v; want recorded", res, err)
	}
	var method, body string
	if err := f.owner.QueryRow(t.Context(), `SELECT method, body FROM events`).Scan(&method, &body); err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPost || body != worst {
		t.Errorf("event = %s %q, want a POST with the body of %d bytes", method, body, len(worst))
	}

	// The store refuses these methods itself; the schema refuses them as well,
	// in case a compromised trigger calls the function directly.
	for _, method := range []string{http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
		if _, err := f.recordDirectly(t, []string{value}, method); err == nil {
			t.Errorf("record_honeytoken_request(%s) recorded the request, want an error", method)
		}
	}
	if n := f.count(t, "SELECT count(*) FROM events"); n != 1 {
		t.Errorf("%d events, want only the POST", n)
	}
}

// The invariant over the real database role: a client cannot tell an enabled
// honeytoken from an unknown, disabled or failing one, or from one of another
// type, by status, headers or body.
func TestTrigger_IdenticalResponsesWithTheDatabase(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	_, enabledURL := f.honeytoken(t, "web_url", true, nil, nil)
	_, disabledURL := f.honeytoken(t, "web_url", false, nil, nil)
	_, enabledImage := f.honeytoken(t, "web_image", true, nil, nil)
	_, disabledImage := f.honeytoken(t, "web_image", false, nil, nil)

	srv, _ := newServer(t, f.store)
	closed := schematest.Open(t, schematest.New(t))
	closed.Close()
	failing, _ := newServer(t, NewStore(closed))

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		for _, suffix := range []string{"", ".gif"} {
			want := fetch(t, srv, method, "/"+strings.Repeat("a", 26)+suffix, nil, nil)
			for name, got := range map[string]response{
				"enabled url":         fetch(t, srv, method, "/"+enabledURL+suffix, nil, nil),
				"disabled url":        fetch(t, srv, method, "/"+disabledURL+suffix, nil, nil),
				"enabled image":       fetch(t, srv, method, "/"+enabledImage+suffix, nil, nil),
				"disabled image":      fetch(t, srv, method, "/"+disabledImage+suffix, nil, nil),
				"database failure":    fetch(t, failing, method, "/"+enabledURL+suffix, nil, nil),
				"no value in the URL": fetch(t, srv, method, "/favicon.ico"+suffix, nil, nil),
			} {
				if !got.equal(want) {
					t.Errorf("%s %q, %s: response %+v, want %+v", method, suffix, name, got, want)
				}
			}
		}
	}
	// Every POST receives the same empty answer, whether the value is live or not.
	body := `{"TargetUserName":"svc-backup"}`
	for _, suffix := range []string{"", ".gif"} {
		want := fetch(t, srv, http.MethodPost, "/"+strings.Repeat("a", 26)+suffix, strings.NewReader(body), nil)
		for name, got := range map[string]response{
			"enabled url":         fetch(t, srv, http.MethodPost, "/"+enabledURL+suffix, strings.NewReader(body), nil),
			"disabled url":        fetch(t, srv, http.MethodPost, "/"+disabledURL+suffix, strings.NewReader(body), nil),
			"enabled image":       fetch(t, srv, http.MethodPost, "/"+enabledImage+suffix, strings.NewReader(body), nil),
			"disabled image":      fetch(t, srv, http.MethodPost, "/"+disabledImage+suffix, strings.NewReader(body), nil),
			"database failure":    fetch(t, failing, http.MethodPost, "/"+enabledURL+suffix, strings.NewReader(body), nil),
			"no value in the URL": fetch(t, srv, http.MethodPost, "/favicon.ico"+suffix, strings.NewReader(body), nil),
		} {
			if !got.equal(want) {
				t.Errorf("POST %q, %s: response %+v, want %+v", suffix, name, got, want)
			}
		}
	}
	// Requests of enabled honeytokens are recorded whatever the form of the URL.
	if n := f.count(t, "SELECT count(*) FROM events"); n != 12 {
		t.Errorf("%d events, want 12", n)
	}
	if n := f.count(t, "SELECT count(*) FROM events WHERE method = 'POST' AND body = '"+body+"'"); n != 4 {
		t.Errorf("%d events of a POST with its body, want 4", n)
	}
}

// The value of a honeytoken records its request wherever it stands, once per
// request.
func TestTrigger_RecordsTheValueFromQueryAndHeadersWithTheDatabase(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	enabledID, enabled := f.honeytoken(t, "web_url", true, nil, nil)
	srv, _ := newServer(t, f.store)
	unknown := strings.Repeat("a", 26)

	fetch(t, srv, http.MethodGet, "/status?key="+enabled, nil, nil)
	fetch(t, srv, http.MethodGet, "/status", nil, http.Header{"X-Api-Key": {"sk_" + enabled}})
	fetch(t, srv, http.MethodPost, "/", strings.NewReader("{}"), http.Header{"Authorization": {"Basic " + basicOf("svc:"+enabled)}})
	fetch(t, srv, http.MethodGet, "/"+unknown+"/"+enabled, nil, nil)
	if n := f.count(t, "SELECT count(*) FROM events WHERE resource_id = $1", enabledID); n != 4 {
		t.Errorf("%d events, want 4: one per request", n)
	}
}

// The first value that belongs to a honeytoken decides, also if the honeytoken is
// disabled, and not the order in which the database finds the rows.
func TestStore_FirstKnownValueDecides(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	enabledID, enabled := f.honeytoken(t, "web_url", true, nil, nil)
	disabledID, disabled := f.honeytoken(t, "web_url", false, ptr("https://a.example.com/"), nil)
	unknown := strings.Repeat("a", 26)

	res, err := f.store.Record(t.Context(), Request{Values: []string{unknown, disabled, enabled}, Method: http.MethodGet})
	if err != nil {
		t.Fatalf("Record() error = %v", err)
	}
	if want := (Result{Outcome: OutcomeDisabled, HoneytokenID: disabledID, RedirectURL: "https://a.example.com/"}); res != want {
		t.Errorf("Record(unknown, disabled, enabled) = %+v, want %+v", res, want)
	}
	if n := f.count(t, "SELECT count(*) FROM events"); n != 0 {
		t.Errorf("%d events, want none: the disabled honeytoken ended the search", n)
	}

	// Either order, repeated, so that the order of the rows cannot decide.
	for range 5 {
		res, err = f.store.Record(t.Context(), Request{Values: []string{enabled, disabled}, Method: http.MethodGet})
		if err != nil || res.Outcome != OutcomeRecorded || res.HoneytokenID != enabledID {
			t.Fatalf("Record(enabled, disabled) = %+v, %v, want the enabled honeytoken", res, err)
		}
	}
	if n := f.count(t, "SELECT count(*) FROM events"); n != 5 {
		t.Errorf("%d events, want 5, one for each request", n)
	}

	res, err = f.store.Record(t.Context(), Request{Values: []string{unknown, strings.Repeat("b", 26)}, Method: http.MethodGet})
	if err != nil || res.Outcome != OutcomeUnknown {
		t.Errorf("Record(unknown, unknown) = %+v, %v, want unknown", res, err)
	}
	// The store refuses a request without values; the function, called
	// directly, finds nothing.
	for name, values := range map[string][]string{"empty": {}, "NULL": nil} {
		if outcome, err := f.recordDirectly(t, values, http.MethodGet); err != nil || outcome != OutcomeUnknown {
			t.Errorf("record_honeytoken_request() with %s values = %s, %v, want unknown", name, outcome, err)
		}
	}
}

// The database accepts as many values as the trigger sends at most and refuses
// more, so that a compromised trigger cannot test many values in one call. The
// two numbers are compared here.
func TestStore_AcceptsAsManyValuesAsTheTriggerSends(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	_, enabled := f.honeytoken(t, "web_url", true, nil, nil)
	var values []string
	for i := range maxCandidates - 1 {
		values = append(values, strings.Repeat(string(rune('a'+i)), triggerValueLength))
	}
	if res, err := f.store.Record(t.Context(), Request{Values: slices.Concat(values, []string{enabled}), Method: http.MethodGet}); err != nil || res.Outcome != OutcomeRecorded {
		t.Errorf("Record(%d values) = %+v, %v, want recorded", maxCandidates, res, err)
	}
	// The store refuses more values itself; the function refuses them as well,
	// in case a compromised trigger calls it directly.
	if _, err := f.recordDirectly(t, slices.Concat(values, []string{enabled, strings.Repeat("z", triggerValueLength)}), http.MethodGet); err == nil {
		t.Errorf("record_honeytoken_request(%d values) error = nil, want a refusal", maxCandidates+1)
	}
	if n := f.count(t, "SELECT count(*) FROM events"); n != 1 {
		t.Errorf("%d events, want 1: the refused call records nothing", n)
	}
}

// An event keeps the scenario that its honeytoken belonged to when it was
// requested, or none, so that the worker correlates it by that scenario even
// if the honeytoken changes its scenario before the event is processed.
func TestStore_EventFreezesTheScenario(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	id, value := f.honeytoken(t, "web_url", true, nil, nil)
	var first, second string
	if err := f.owner.QueryRow(t.Context(), `INSERT INTO scenarios (name) VALUES ('a') RETURNING id`).Scan(&first); err != nil {
		t.Fatal(err)
	}
	if err := f.owner.QueryRow(t.Context(), `INSERT INTO scenarios (name) VALUES ('b') RETURNING id`).Scan(&second); err != nil {
		t.Fatal(err)
	}
	record := func(scenarioID *string) {
		t.Helper()
		if _, err := f.owner.Exec(t.Context(), `UPDATE honeytokens SET scenario_id = $2 WHERE id = $1`, id, scenarioID); err != nil {
			t.Fatal(err)
		}
		if res, err := f.store.Record(t.Context(), Request{Values: []string{value}, Method: http.MethodGet}); err != nil || res.Outcome != OutcomeRecorded {
			t.Fatalf("Record() = %+v, %v", res, err)
		}
	}
	record(nil)
	record(&first)
	record(&second)
	if _, err := f.owner.Exec(t.Context(), `UPDATE honeytokens SET scenario_id = NULL WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}

	rows, err := f.owner.Query(t.Context(), `SELECT coalesce(scenario_id::text, '') FROM events ORDER BY recorded_at`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"", first, second}; !slices.Equal(got, want) {
		t.Errorf("scenarios of the events = %v, want %v", got, want)
	}
}

// An event keeps the names of its honeytoken and of its scenario as they were
// when it was requested, so that the incident can name what was triggered after
// the honeytoken is renamed or deleted.
func TestStore_EventFreezesTheNames(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	id, value := f.honeytoken(t, "web_url", true, nil, nil)
	var sc string
	if err := f.owner.QueryRow(t.Context(), `INSERT INTO scenarios (name) VALUES ('Finance') RETURNING id`).Scan(&sc); err != nil {
		t.Fatal(err)
	}
	record := func() {
		t.Helper()
		if res, err := f.store.Record(t.Context(), Request{Values: []string{value}, Method: http.MethodGet}); err != nil || res.Outcome != OutcomeRecorded {
			t.Fatalf("Record() = %+v, %v", res, err)
		}
	}
	if _, err := f.owner.Exec(t.Context(), `UPDATE honeytokens SET name = 'Wiki', scenario_id = $2 WHERE id = $1`, id, sc); err != nil {
		t.Fatal(err)
	}
	record()
	if _, err := f.owner.Exec(t.Context(), `UPDATE honeytokens SET name = 'Renamed', scenario_id = NULL WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Exec(t.Context(), `UPDATE scenarios SET name = 'Other' WHERE id = $1`, sc); err != nil {
		t.Fatal(err)
	}
	record()

	if n := f.count(t, `SELECT count(*) FROM events WHERE resource_id = $1 AND resource_name = 'Wiki' AND scenario_name = 'Finance'`, id); n != 1 {
		t.Errorf("%d events with the names at the time of the request, want 1", n)
	}
	if n := f.count(t, `SELECT count(*) FROM events WHERE resource_id = $1 AND resource_name = 'Renamed' AND scenario_name IS NULL`, id); n != 1 {
		t.Errorf("%d events of the renamed honeytoken without a scenario, want 1", n)
	}
}
