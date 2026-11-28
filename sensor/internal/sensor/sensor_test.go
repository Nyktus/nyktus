// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package sensor_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"nyktus.org/nyktus/sensor/internal/clock/clocktest"
	"nyktus.org/nyktus/sensor/internal/config"
	"nyktus.org/nyktus/sensor/internal/listener"
	"nyktus.org/nyktus/sensor/internal/report"
	"nyktus.org/nyktus/sensor/internal/sensor"
)

const (
	secretOne = "Abcdefghijklmnopqrstuvwxyz0123456789-_ABCDE"
	secretTwo = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	idOne     = "7d2a51c4-3b8e-4f0a-9c6d-1e2f3a4b5c6d"
	idTwo     = "11111111-2222-4333-8444-555555555555"
	// deadline bounds every wait of a test, so that a fault fails it instead of
	// hanging it.
	deadline = 10 * time.Second
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type received struct {
	authorization string
	body          []byte
}

// trigger records what sensors send to it. Until release is closed, it does
// not answer.
type trigger struct {
	*httptest.Server
	requests chan received
	release  chan struct{}
}

func newTrigger(t *testing.T, blocked bool) *trigger {
	t.Helper()
	tr := &trigger{requests: make(chan received, 64), release: make(chan struct{})}
	if !blocked {
		close(tr.release)
	}
	tr.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		tr.requests <- received{authorization: r.Header.Get("Authorization"), body: body}
		select {
		case <-tr.release:
		case <-r.Context().Done():
		}
		http.Redirect(w, r, "https://example.org/", http.StatusFound)
	}))
	t.Cleanup(tr.Close)
	t.Cleanup(func() {
		select {
		case <-tr.release:
		default:
			close(tr.release)
		}
	})
	return tr
}

func (tr *trigger) next(t *testing.T) received {
	t.Helper()
	select {
	case r := <-tr.requests:
		return r
	case <-time.After(deadline):
		t.Fatal("the trigger received no report")
		return received{}
	}
}

// running is a sensor in the process.
type running struct {
	t     *testing.T
	clock *clocktest.Fake
	logs  *syncBuffer
	// addrs is the first address of each honeypot, and all of them in the order
	// of the configuration.
	addrs  map[string]net.Addr
	all    map[string][]net.Addr
	cancel context.CancelFunc
	// finished is closed when Run has returned, with its error in err.
	finished chan struct{}
	err      error
}

func parse(t *testing.T, triggerURL string, honeypots string) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sensor.yaml")
	data := "environment: development\ntrigger_url: " + triggerURL + "\nhoneypots:\n" + honeypots
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

const oneHoneypot = "  - id: " + idOne + "\n    service: telnet\n    listen: \"127.0.0.1:2323\"\n    secret: " + secretOne + "\n"

func start(t *testing.T, cfg *config.Config, tweak func(*sensor.Options)) *running {
	t.Helper()
	r := &running{t: t, clock: clocktest.New(), logs: &syncBuffer{}, addrs: map[string]net.Addr{}, all: map[string][]net.Addr{}, finished: make(chan struct{})}
	// The configuration names ports, which it must, and the test takes free ones.
	listeners := 0
	for i := range cfg.Honeypots {
		n := max(len(cfg.Honeypots[i].Listen), 1)
		cfg.Honeypots[i].Listen = slices.Repeat(config.Listen{"127.0.0.1:0"}, n)
		listeners += n
	}
	var mu sync.Mutex
	listening := make(chan struct{}, listeners)
	opts := sensor.Options{
		Config:  cfg,
		Version: "0.1.0",
		Logger:  slog.New(slog.NewJSONHandler(r.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Clock:   r.clock,
		Listening: func(id string, addr net.Addr) {
			mu.Lock()
			if _, ok := r.addrs[id]; !ok {
				r.addrs[id] = addr
			}
			r.all[id] = append(r.all[id], addr)
			mu.Unlock()
			listening <- struct{}{}
		},
	}
	if tweak != nil {
		tweak(&opts)
	}
	ctx, cancel := context.WithCancel(t.Context())
	r.cancel = cancel
	go func() {
		r.err = sensor.Run(ctx, opts)
		close(r.finished)
	}()
	for range listeners {
		select {
		case <-listening:
		case <-r.finished:
			t.Fatalf("Run() = %v before the honeypots listened", r.err)
		case <-time.After(deadline):
			t.Fatal("the honeypots did not listen")
		}
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.finished:
		case <-time.After(deadline):
		}
	})
	return r
}

func (r *running) addr(id string) string {
	r.t.Helper()
	return r.addrs[id].String()
}

func (r *running) stop() error {
	r.t.Helper()
	r.cancel()
	select {
	case <-r.finished:
		return r.err
	case <-time.After(deadline):
		r.t.Fatal("Run did not return")
		return nil
	}
}

// client is an attacker.
type client struct {
	conn net.Conn
	r    *bufio.Reader
}

func connect(t *testing.T, addr string) *client {
	t.Helper()
	conn, err := (&net.Dialer{Timeout: deadline}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(deadline))
	return &client{conn: conn, r: bufio.NewReader(conn)}
}

// until reads until the server has written s.
func (c *client) until(t *testing.T, s string) {
	t.Helper()
	var got []byte
	for !bytes.HasSuffix(got, []byte(s)) {
		b, err := c.r.ReadByte()
		if err != nil {
			t.Fatalf("read until %q: %v (got %q)", s, err, got)
		}
		got = append(got, b)
	}
}

func (c *client) send(t *testing.T, s string) {
	t.Helper()
	if _, err := io.WriteString(c.conn, s); err != nil {
		t.Fatal(err)
	}
}

func decodeSession(t *testing.T, rc received) report.Session {
	t.Helper()
	var s report.Session
	dec := json.NewDecoder(bytes.NewReader(rc.body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		t.Fatalf("decode %s: %v", rc.body, err)
	}
	return s
}

func TestRun_TelnetSession_IsReportedWithItsAttempts(t *testing.T) {
	t.Parallel()

	tr := newTrigger(t, false)
	r := start(t, parse(t, tr.URL, oneHoneypot), nil)

	// The honeypot says that it runs, with the secret of its honeypot.
	hb := tr.next(t)
	if hb.authorization != "Bearer "+secretOne || string(hb.body) != `{"version":3,"type":"heartbeat","sensor_version":"0.1.0"}` {
		t.Errorf("first report = %+v, want the heartbeat of the honeypot", hb)
	}

	c := connect(t, r.addr(idOne))
	c.until(t, "login: ")
	c.send(t, "mallory-typed-this\r\n")
	c.until(t, "Password: ")
	c.send(t, "hunter2-typed-this\r\n")
	c.until(t, "Login incorrect\r\nlogin: ")
	_ = c.conn.Close()

	rc := tr.next(t)
	s := decodeSession(t, rc)
	_, port, _ := net.SplitHostPort(r.addr(idOne))
	if rc.authorization != "Bearer "+secretOne || s.Version != 3 || s.Type != "session" || s.ClientIP != "127.0.0.1" || strconv.Itoa(s.Port) != port ||
		len(s.Attempts) != 1 || s.Attempts[0].Username != "mallory-typed-this" || s.Attempts[0].Password == nil || *s.Attempts[0].Password != "hunter2-typed-this" {
		t.Errorf("report = %+v (%s), want the session with one login", s, rc.authorization)
	}
	if err := r.stop(); err != nil {
		t.Errorf("Run() = %v", err)
	}

	// Neither the secret nor what the attacker typed reaches the log.
	logs := r.logs.String()
	for _, forbidden := range []string{secretOne, "mallory-typed-this", "hunter2"} {
		if strings.Contains(logs, forbidden) {
			t.Errorf("log holds %q: %s", forbidden, logs)
		}
	}
	for _, want := range []string{"sensor: honeypot listening", "sensor: started", "sensor: stopped", `"honeypot_id":"` + idOne + `"`, `"service":"telnet"`, `"event_type":"login_attempt"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %s: %s", want, logs)
		}
	}
}

// Every honeypot reports with its own secret.
func TestRun_TwoHoneypots_ReportWithTheirOwnSecrets(t *testing.T) {
	t.Parallel()

	tr := newTrigger(t, false)
	two := "  - id: " + idTwo + "\n    service: telnet\n    listen: \"127.0.0.1:2324\"\n    secret: " + secretTwo + "\n"
	r := start(t, parse(t, tr.URL, oneHoneypot+two), nil)

	got := map[string]bool{tr.next(t).authorization: true, tr.next(t).authorization: true}
	if !got["Bearer "+secretOne] || !got["Bearer "+secretTwo] {
		t.Errorf("heartbeats came with %v, want one for each honeypot", got)
	}

	c := connect(t, r.addr(idTwo))
	c.until(t, "login: ")
	_ = c.conn.Close()
	rc := tr.next(t)
	if rc.authorization != "Bearer "+secretTwo {
		t.Errorf("session reported with %q, want the secret of the honeypot that was reached", rc.authorization)
	}
	if s := decodeSession(t, rc); len(s.Attempts) != 0 {
		t.Errorf("attempts = %+v, want a session that only connected", s.Attempts)
	}
}

// The log of a sensor with the default level says that connections arrive and
// their sessions reach the trigger: as counts for each honeypot that had any,
// once an interval and once more when the sensor stops, because an attacker
// decides how many there are.
func TestRun_Activity_IsLoggedAtInfoAsCountsForEachHoneypot(t *testing.T) {
	t.Parallel()

	tr := newTrigger(t, false)
	two := "  - id: " + idTwo + "\n    service: telnet\n    listen: \"127.0.0.1:2324\"\n    secret: " + secretTwo + "\n"
	r := start(t, parse(t, tr.URL, oneHoneypot+two), nil)
	tr.next(t)
	tr.next(t)

	for range 2 {
		c := connect(t, r.addr(idOne))
		c.until(t, "login: ")
		_ = c.conn.Close()
		tr.next(t)
	}
	if strings.Contains(r.logs.String(), "sensor: activity") {
		t.Error("activity logged before the interval ended")
	}
	if err := r.stop(); err != nil {
		t.Fatalf("Run() = %v", err)
	}

	records := activity(t, r.logs.String())
	if len(records) != 1 {
		t.Fatalf("%d activity records, want one for the honeypot that was reached: %v", len(records), records)
	}
	got := records[0]
	if got["level"] != "INFO" || got["honeypot_id"] != idOne || got["service"] != "telnet" || got["connections"] != 2.0 || got["reported"] != 2.0 {
		t.Errorf("activity = %v, want 2 connections and 2 reported sessions of the first honeypot at INFO", got)
	}
}

// activity returns the records of the activity in the log.
func activity(t *testing.T, logs string) []map[string]any {
	t.Helper()
	var records []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(logs), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if rec["msg"] == "sensor: activity" {
			records = append(records, rec)
		}
	}
	return records
}

func TestRun_BannerAndPrompt_AreTheOnesOfTheConfiguration(t *testing.T) {
	t.Parallel()

	tr := newTrigger(t, false)
	custom := oneHoneypot + "    banner: \"User Access Verification\\r\\n\\r\\n\"\n    login_prompt: \"Username: \"\n"
	r := start(t, parse(t, tr.URL, custom), nil)

	c := connect(t, r.addr(idOne))
	c.until(t, "User Access Verification\r\n\r\nUsername: ")
}

func TestRun_DefaultBanner(t *testing.T) {
	t.Parallel()

	tr := newTrigger(t, false)
	r := start(t, parse(t, tr.URL, oneHoneypot), nil)

	c := connect(t, r.addr(idOne))
	c.until(t, "\r\nUbuntu 22.04.4 LTS\r\nlogin: ")
}

// The sensor delivers what an open session had done when it stops.
func TestRun_Stop_ReportsOpenSessions(t *testing.T) {
	t.Parallel()

	tr := newTrigger(t, false)
	r := start(t, parse(t, tr.URL, oneHoneypot), nil)
	tr.next(t) // the heartbeat

	c := connect(t, r.addr(idOne))
	c.until(t, "login: ")
	c.send(t, "root\r\n")
	c.until(t, "Password: ")

	if err := r.stop(); err != nil {
		t.Errorf("Run() = %v", err)
	}
	s := decodeSession(t, tr.next(t))
	if len(s.Attempts) != 1 || s.Attempts[0].Username != "root" || s.Attempts[0].Password != nil {
		t.Errorf("attempts = %+v, want the login without a password", s.Attempts)
	}
}

// A trigger that does not answer does not keep the sensor from stopping.
func TestRun_Stop_EndsAtTheDeadlineOfTheDrain(t *testing.T) {
	t.Parallel()

	tr := newTrigger(t, true)
	r := start(t, parse(t, tr.URL, oneHoneypot), func(o *sensor.Options) { o.DrainTimeout = 50 * time.Millisecond })
	tr.next(t) // the heartbeat, which is not answered

	c := connect(t, r.addr(idOne))
	c.until(t, "login: ")
	_ = c.conn.Close()
	tr.next(t) // the session, which is not answered either

	if err := r.stop(); err != nil {
		t.Errorf("Run() = %v", err)
	}
	if logs := r.logs.String(); !strings.Contains(logs, "sensor: reports not sent") || !strings.Contains(logs, `"shutdown":1`) {
		t.Errorf("log = %s, want the session counted as lost to the shutdown", logs)
	}
	// A connection whose session did not reach the trigger shows in the
	// activity as a connection without a report.
	if got := activity(t, r.logs.String()); len(got) != 1 || got[0]["connections"] != 1.0 || got[0]["reported"] != 0.0 {
		t.Errorf("activity = %v, want 1 connection and no reported session", got)
	}
}

func TestRun_HoneypotThatCannotBind_EndsTheStart(t *testing.T) {
	t.Parallel()

	busy, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busy.Close() })
	free, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	freeAddr := free.Addr().String()
	_ = free.Close()

	tr := newTrigger(t, false)
	honeypots := "  - id: " + idOne + "\n    service: telnet\n    listen: \"" + freeAddr + "\"\n    secret: " + secretOne + "\n" +
		"  - id: " + idTwo + "\n    service: telnet\n    listen: \"" + busy.Addr().String() + "\"\n    secret: " + secretTwo + "\n"
	err = sensor.Run(t.Context(), sensor.Options{
		Config: parse(t, tr.URL, honeypots),
		Logger: slog.New(slog.DiscardHandler),
		Clock:  clocktest.New(),
	})
	if err == nil || !strings.Contains(err.Error(), idTwo) {
		t.Fatalf("Run() = %v, want an error that names the honeypot that could not bind", err)
	}
	// The first honeypot gave its port back: a sensor that runs some of its
	// honeypots is not started.
	again, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", freeAddr)
	if err != nil {
		t.Fatalf("the port of the first honeypot is still taken: %v", err)
	}
	_ = again.Close()
	select {
	case rc := <-tr.requests:
		t.Errorf("a sensor that did not start reported %s", rc.body)
	default:
	}
}

// What the sensor turned away is logged once for each interval, as counts.
func TestRun_RefusedConnections_AreLoggedOncePerInterval(t *testing.T) {
	t.Parallel()

	tr := newTrigger(t, false)
	r := start(t, parse(t, tr.URL, oneHoneypot), nil)
	// The heartbeat was sent and both loops wait.
	r.clock.BlockUntil(2)

	var held []*client
	for range 8 {
		c := connect(t, r.addr(idOne))
		c.until(t, "login: ")
		held = append(held, c)
	}
	ninth := connect(t, r.addr(idOne))
	if _, err := ninth.r.ReadByte(); err == nil {
		t.Fatal("the ninth connection of one source was served")
	}

	r.clock.Advance(time.Minute - time.Nanosecond)
	if strings.Contains(r.logs.String(), "connections refused") {
		t.Error("logged before the interval ended")
	}
	r.clock.Advance(time.Nanosecond)
	// The loop has logged and waits again: the heartbeat, the loop itself and
	// the limit of time of each open connection.
	r.clock.BlockUntil(2 + len(held))

	logs := r.logs.String()
	for _, want := range []string{"sensor: connections refused", `"too_many_from_source":1`, `"too_many":0`, `"honeypot_id":"` + idOne + `"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %s: %s", want, logs)
		}
	}
	_ = held
}

// 0.0.0.0 takes IPv4 only, as the operator means, so a honeypot on it and one
// on an IPv6 address can use the same port. With the network "tcp", Go would
// listen on both families for the wildcard and the second would not bind.
func TestRun_IPv4Wildcard_LeavesIPv6ThePort(t *testing.T) {
	t.Parallel()

	if probe, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp6", "[::1]:0"); err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	} else {
		_ = probe.Close()
	}

	// A port that was free a moment ago can be taken by a test that runs at the same time, which
	// binds the wildcard of IPv4 with port 0. The test then looks for another port.
	for range 10 {
		port := freeOnBothFamilies(t)
		err := runOnTwoFamilies(t, port)
		if err == nil {
			return
		}
		if !strings.Contains(err.Error(), "address already in use") {
			t.Fatalf("Run() = %v, want both honeypots to bind", err)
		}
	}
	t.Fatal("no port was free on both families")
}

// freeOnBothFamilies returns a port that was free on the wildcard of IPv4 and on the loopback of
// IPv6 when it looked.
func freeOnBothFamilies(t *testing.T) int {
	t.Helper()
	for range 50 {
		v4, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		port := v4.Addr().(*net.TCPAddr).Port
		v6, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp6", "[::1]:"+strconv.Itoa(port))
		_ = v4.Close()
		if err == nil {
			_ = v6.Close()
			return port
		}
	}
	t.Fatal("no port is free on both families")
	return 0
}

// runOnTwoFamilies starts the sensor with a honeypot on the wildcard of IPv4 and one on the loopback
// of IPv6 with the same port, and returns the error of the start if one does not bind.
func runOnTwoFamilies(t *testing.T, port int) error {
	t.Helper()
	tr := newTrigger(t, false)
	honeypots := "  - id: " + idOne + "\n    service: telnet\n    listen: \"0.0.0.0:" + strconv.Itoa(port) + "\"\n    secret: " + secretOne + "\n" +
		"  - id: " + idTwo + "\n    service: telnet\n    listen: \"[::1]:" + strconv.Itoa(port) + "\"\n    secret: " + secretTwo + "\n"
	ctx, cancel := context.WithCancel(t.Context())
	listening := make(chan string, 2)
	done := make(chan error, 1)
	go func() {
		done <- sensor.Run(ctx, sensor.Options{
			Config:    parse(t, tr.URL, honeypots),
			Logger:    slog.New(slog.DiscardHandler),
			Clock:     clocktest.New(),
			Listening: func(id string, _ net.Addr) { listening <- id },
		})
	}()
	for range 2 {
		select {
		case <-listening:
		case err := <-done:
			cancel()
			return err
		case <-time.After(deadline):
			cancel()
			t.Fatal("the honeypots did not listen")
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run() = %v", err)
	}
	return nil
}

func TestDefaults_AreTheDocumentedOnes(t *testing.T) {
	t.Parallel()

	if sensor.DrainTimeout != 15*time.Second || sensor.StatsInterval != time.Minute {
		t.Errorf("DrainTimeout = %v, StatsInterval = %v; want 15s and 1m", sensor.DrainTimeout, sensor.StatsInterval)
	}
}

func TestRun_MissingDependencies_Panic(t *testing.T) {
	t.Parallel()

	defer func() {
		if recover() == nil {
			t.Error("Run() did not panic without a configuration")
		}
	}()
	_ = sensor.Run(t.Context(), sensor.Options{})
}

// One tcp honeypot listens on all its addresses with one secret and one
// heartbeat, and each session names the port that was reached.
func TestRun_TCPHoneypotWithSeveralPorts_ReportsThePortOfEachSession(t *testing.T) {
	t.Parallel()

	tr := newTrigger(t, false)
	entry := "  - id: " + idOne + "\n    service: tcp\n    listen: [\":3389\", \":445\", \":1433\"]\n    secret: " + secretOne + "\n    banner: \"hello\\r\\n\"\n"
	r := start(t, parse(t, tr.URL, entry), nil)

	if hb := tr.next(t); string(hb.body) != `{"version":3,"type":"heartbeat","sensor_version":"0.1.0"}` {
		t.Errorf("first report = %s, want the heartbeat", hb.body)
	}
	addrs := r.all[idOne]
	if len(addrs) != 3 {
		t.Fatalf("%d addresses listening, want 3", len(addrs))
	}
	ports := map[string]bool{}
	for _, a := range addrs {
		ports[strconv.Itoa(a.(*net.TCPAddr).Port)] = true
	}
	if len(ports) != 3 {
		t.Fatalf("ports = %v, want three different ones", ports)
	}

	for i, a := range addrs {
		c := connect(t, a.String())
		c.until(t, "hello\r\n")
		c.send(t, "GET / HTTP/1.1\r\nAuthorization: Basic bWFsbG9yeTpodW50ZXIy\r\n\r\n")
		_ = c.conn.Close()
		rc := tr.next(t)
		s := decodeSession(t, rc)
		if rc.authorization != "Bearer "+secretOne || s.Type != "session" || strconv.Itoa(s.Port) != strconv.Itoa(a.(*net.TCPAddr).Port) || len(s.Attempts) != 0 {
			t.Errorf("address %d: report = %+v (%s), want a session that only connected, to port %s", i, s, rc.authorization, a)
		}
		if strings.Contains(string(rc.body), "bWFsbG9yeT") || strings.Contains(string(rc.body), "GET") {
			t.Errorf("address %d: report %s holds what the client sent", i, rc.body)
		}
	}
	if err := r.stop(); err != nil {
		t.Errorf("Run() = %v", err)
	}
	if got := strings.Count(r.logs.String(), "sensor: honeypot listening"); got != 3 {
		t.Errorf("%d honeypot listening records, want one for each address", got)
	}
}

// A honeypot that cannot bind one of its addresses stops the sensor, and the
// addresses that it had bound are free again.
func TestRun_TCPHoneypotWhoseSecondPortIsTaken_FailsAndLeavesNothingBound(t *testing.T) {
	t.Parallel()

	busy, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busy.Close() })
	free, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	freeAddr := free.Addr().String()
	_ = free.Close()

	tr := newTrigger(t, false)
	cfg := parse(t, tr.URL, "  - id: "+idOne+"\n    service: tcp\n    listen: [\"127.0.0.1:1\", \"127.0.0.1:2\"]\n    secret: "+secretOne+"\n")
	cfg.Honeypots[0].Listen = config.Listen{freeAddr, busy.Addr().String()}
	err = sensor.Run(t.Context(), sensor.Options{Config: cfg, Version: "0.1.0", Logger: slog.New(slog.DiscardHandler), Clock: clocktest.New()})
	if err == nil || !strings.Contains(err.Error(), "honeypot "+idOne) {
		t.Fatalf("Run() = %v, want the honeypot that failed to bind", err)
	}
	again, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", freeAddr)
	if err != nil {
		t.Fatalf("the first address stays bound after the failure: %v", err)
	}
	_ = again.Close()
}

// The addresses of one honeypot share its limits: a source that holds the
// connections it may have to one port is refused on the others.
func TestRun_TCPHoneypotWithSeveralPorts_SharesItsLimitsBetweenThem(t *testing.T) {
	t.Parallel()

	tr := newTrigger(t, false)
	entry := "  - id: " + idOne + "\n    service: tcp\n    listen: [\":3389\", \":445\"]\n    secret: " + secretOne + "\n"
	r := start(t, parse(t, tr.URL, entry), nil)

	addrs := r.all[idOne]
	for range listener.MaxPerSource {
		connect(t, addrs[0].String())
	}
	// The sensor admits the connections one after the other, so the ninth on
	// the other port is refused once the first eight are counted.
	refused := false
	for end := time.Now().Add(deadline); !refused && time.Now().Before(end); {
		c := connect(t, addrs[1].String())
		_ = c.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, err := c.r.ReadByte()
		refused = errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)
		_ = c.conn.Close()
	}
	if !refused {
		t.Error("a ninth connection of the source to the second port was served, want it refused")
	}
}
