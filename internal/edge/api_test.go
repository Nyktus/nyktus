// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package edge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"nyktus.org/nyktus/internal/trigger"
)

var update = flag.Bool("update", false, "write the golden files")

const testSecret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func newAPI(b *Buffer, hold time.Duration, stop <-chan struct{}) *api {
	return &api{b: b, secretHash: hashOf(testSecret), hold: hold, stop: stop}
}

func hashOf(secret string) (h [32]byte) {
	copy(h[:], trigger.SecretHash(secret))
	return h
}

func call(a *api, method, target, authorization string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), method, target, nil)
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}

// fetch asks for the entries after the number after, or from the oldest for an
// empty one.
func fetch(t *testing.T, a *api, after string) Response {
	t.Helper()
	target := ItemsPath
	if after != "" {
		target += "?after=" + after
	}
	w := call(a, http.MethodGet, target, "Bearer "+testSecret)
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s = %d", target, w.Code)
	}
	dec := json.NewDecoder(w.Body)
	dec.DisallowUnknownFields()
	var res Response
	if err := dec.Decode(&res); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return res
}

func at(res Response, n uint64) string { return res.Epoch + ":" + strconv.FormatUint(n, 10) }

func numbers(res Response) []uint64 {
	var n []uint64
	for _, it := range res.Items {
		n = append(n, it.Seq)
	}
	return n
}

func TestAPI_RefusesEveryOtherCredentialInTheSameWay(t *testing.T) {
	t.Parallel()

	b, _, log := newBuffer(MinBufferBytes)
	queue(t, b, request())
	a := newAPI(b, 0, nil)
	want := call(a, http.MethodGet, ItemsPath, "")
	tests := map[string]string{
		"no header":         "",
		"wrong secret":      "Bearer " + strings.Repeat("B", 43),
		"short secret":      "Bearer " + testSecret[:42],
		"long secret":       "Bearer " + testSecret + "A",
		"no scheme":         testSecret,
		"another scheme":    "Basic " + testSecret,
		"the hash":          "Bearer " + base64.StdEncoding.EncodeToString(trigger.SecretHash(testSecret)),
		"an empty bearer":   "Bearer ",
		"the secret, twice": "Bearer " + testSecret + " " + testSecret,
	}
	for name, authorization := range tests {
		for _, target := range []string{ItemsPath, "/", ItemsPath + "?after=x"} {
			got := call(a, http.MethodGet, target, authorization)
			if got.Code != http.StatusUnauthorized || got.Body.Len() != 0 || got.Header().Get("WWW-Authenticate") != want.Header().Get("WWW-Authenticate") {
				t.Errorf("%s at %s: %d %q, want the one refusal", name, target, got.Code, got.Body)
			}
		}
	}
	if n, _ := b.len(); n != 1 {
		t.Errorf("a refused fetch released entries")
	}
	b.flush(t.Context())
	if out := log.String(); !strings.Contains(out, `"msg":"edge: fetches refused"`) || strings.Contains(out, testSecret[:20]) {
		t.Errorf("log = %s, want a count and no credential", out)
	}
}

// An edge whose secret hash is that of the empty string would otherwise admit a
// request without a header.
func TestAPI_NeedsTheBearerScheme(t *testing.T) {
	t.Parallel()

	b, _, _ := newBuffer(MinBufferBytes)
	a := &api{b: b, secretHash: hashOf("")}
	if got := call(a, http.MethodGet, ItemsPath, ""); got.Code != http.StatusUnauthorized {
		t.Errorf("without a header = %d, want 401", got.Code)
	}
}

func TestAPI_AnswersOneRouteWithStrictParameters(t *testing.T) {
	t.Parallel()

	b, _, _ := newBuffer(MinBufferBytes)
	queue(t, b, request())
	a := newAPI(b, 0, nil)
	res := fetch(t, a, "")
	tests := []struct {
		method, target string
		want           int
	}{
		{http.MethodGet, "/", http.StatusNotFound},
		{http.MethodGet, ItemsPath + "/", http.StatusNotFound},
		{http.MethodPost, ItemsPath, http.StatusNotFound},
		{http.MethodDelete, ItemsPath, http.StatusNotFound},
		{http.MethodGet, ItemsPath + "?before=1", http.StatusBadRequest},
		{http.MethodGet, ItemsPath + "?after=" + at(res, 1) + "&x=1", http.StatusBadRequest},
		{http.MethodGet, ItemsPath + "?after=" + at(res, 1) + "&after=" + at(res, 1), http.StatusBadRequest},
		{http.MethodGet, ItemsPath + "?after=1", http.StatusBadRequest},
		{http.MethodGet, ItemsPath + "?after=:1", http.StatusBadRequest},
		{http.MethodGet, ItemsPath + "?after=" + res.Epoch + ":-1", http.StatusBadRequest},
		{http.MethodGet, ItemsPath + "?after=%zz", http.StatusBadRequest},
		// Nothing releases what was never sent.
		{http.MethodGet, ItemsPath + "?after=" + at(res, 2), http.StatusBadRequest},
	}
	for _, tt := range tests {
		if got := call(a, tt.method, tt.target, "Bearer "+testSecret); got.Code != tt.want || got.Body.Len() != 0 {
			t.Errorf("%s %s = %d %q, want %d", tt.method, tt.target, got.Code, got.Body, tt.want)
		}
	}
	if n, _ := b.len(); n != 1 {
		t.Errorf("a refused request released entries")
	}
}

func TestAPI_ReleasesWhatTheCollectorHasRecorded(t *testing.T) {
	t.Parallel()

	b, _, _ := newBuffer(MinBufferBytes)
	for range 3 {
		queue(t, b, request())
	}
	a := newAPI(b, 0, nil)

	first := fetch(t, a, "")
	if again := fetch(t, a, ""); len(first.Items) != 3 || len(again.Items) != 3 || first.Acked != 0 {
		t.Fatalf("a fetch without after: %v then %v, acked %d; want all three twice", numbers(first), numbers(again), first.Acked)
	}
	// The number of another run of the edge releases nothing.
	if got := fetch(t, a, "00000000-0000-4000-8000-000000000000:3"); len(got.Items) != 3 || got.Epoch != first.Epoch || got.Acked != 0 {
		t.Errorf("after of another epoch: %v, acked %d", numbers(got), got.Acked)
	}
	got := fetch(t, a, at(first, 2))
	if len(got.Items) != 1 || got.Items[0].Seq != 3 || got.Acked != 2 {
		t.Errorf("after 2: %v, acked %d; want [3], acked 2", numbers(got), got.Acked)
	}
	// An answer that was lost is asked for again.
	if again := fetch(t, a, at(first, 2)); len(again.Items) != 1 || again.Acked != 2 {
		t.Errorf("after 2 again: %v, acked %d", numbers(again), again.Acked)
	}
	if got := fetch(t, a, at(first, 3)); len(got.Items) != 0 || got.Items == nil || got.Acked != 3 {
		t.Errorf("after 3: %v, acked %d; want an empty list, acked 3", got.Items, got.Acked)
	}
}

// Whoever else holds the secret can empty an edge. The collector notices it,
// because the edge names a higher number than the collector has recorded.
func TestAPI_NamesTheHighestNumberThatAnyoneReleased(t *testing.T) {
	t.Parallel()

	b, _, _ := newBuffer(MinBufferBytes)
	queue(t, b, request())
	queue(t, b, request())
	a := newAPI(b, 0, nil)
	first := fetch(t, a, "")
	fetch(t, a, at(first, 2)) // someone else
	queue(t, b, request())

	got := fetch(t, a, at(first, 1)) // the collector, which recorded 1
	if got.Acked != 2 || len(got.Items) != 1 || got.Items[0].Seq != 3 {
		t.Errorf("acked = %d, items %v; want 2 and [3]", got.Acked, numbers(got))
	}
}

func TestAPI_AgesCountFromTheArrival(t *testing.T) {
	t.Parallel()

	b, c, _ := newBuffer(MinBufferBytes)
	queue(t, b, request())
	c.advance(1500 * time.Millisecond)
	if got := fetch(t, newAPI(b, 0, nil), ""); got.Items[0].AgeMS != 1500 {
		t.Errorf("age_ms = %d, want 1500", got.Items[0].AgeMS)
	}
}

func TestAPI_BoundsAnAnswerByTheNumberOfItems(t *testing.T) {
	t.Parallel()

	b, _, _ := newBuffer(MinBufferBytes)
	for range MaxItems + 1 {
		queue(t, b, request())
	}
	a := newAPI(b, 0, nil)
	got := fetch(t, a, "")
	if len(got.Items) != MaxItems {
		t.Fatalf("%d items, want %d", len(got.Items), MaxItems)
	}
	if rest := fetch(t, a, at(got, MaxItems)); len(rest.Items) != 1 {
		t.Errorf("the rest: %v", numbers(rest))
	}
}

func TestAPI_BoundsAnAnswerBySize(t *testing.T) {
	t.Parallel()

	b, _, _ := newBuffer(DefaultBufferBytes)
	body := strings.Repeat("x", 64<<10)
	for range MaxItems {
		queueSession(t, b, body)
	}
	a := newAPI(b, 0, nil)
	var seen uint64
	after := ""
	for seen < MaxItems {
		w := call(a, http.MethodGet, ItemsPath+after, "Bearer "+testSecret)
		if w.Body.Len() > MaxResponseBytes {
			t.Fatalf("answer of %d bytes", w.Body.Len())
		}
		var res Response
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		// An answer is filled up to the bound.
		if len(res.Items) == 0 || res.Items[0].Seq != seen+1 || (len(res.Items) < 40 && res.Items[len(res.Items)-1].Seq < MaxItems) {
			t.Fatalf("answer holds %v after %d", numbers(res), seen)
		}
		seen = res.Items[len(res.Items)-1].Seq
		after = "?after=" + at(res, seen)
	}
}

func TestAPI_DoesNotEscapeForHTML(t *testing.T) {
	t.Parallel()

	b, _, _ := newBuffer(MinBufferBytes)
	r := request()
	r.UserAgent = "<a&b>"
	queue(t, b, r)
	if got := call(newAPI(b, 0, nil), http.MethodGet, ItemsPath, "Bearer "+testSecret).Body.String(); !strings.Contains(got, "<a&b>") {
		t.Errorf("answer = %s", got)
	}
}

// startFetch fetches in the background.
func startFetch(a *api) <-chan *httptest.ResponseRecorder {
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- call(a, http.MethodGet, ItemsPath, "Bearer "+testSecret) }()
	return done
}

func await(t *testing.T, done <-chan *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	select {
	case w := <-done:
		return w
	case <-time.After(5 * time.Second):
		t.Fatal("the fetch did not return")
		return nil
	}
}

func TestAPI_AFetchWaitsForAnEntry(t *testing.T) {
	t.Parallel()

	b, c, _ := newBuffer(MinBufferBytes)
	// The fetch reads the time as it counts the entries, under the lock under
	// which it takes the channel that the next entry closes. So an entry that
	// is queued after that can only be found by waking the fetch.
	looked := make(chan struct{})
	var once sync.Once
	b.now = func() time.Time {
		once.Do(func() { close(looked) })
		return c.Now()
	}
	done := startFetch(newAPI(b, time.Hour, nil))
	<-looked
	queue(t, b, request())
	if body := await(t, done).Body.String(); !strings.Contains(body, `"seq":1`) {
		t.Errorf("answer = %s", body)
	}
}

func TestAPI_AFetchEndsAfterTheHoldTimeAndWhenTheEdgeStops(t *testing.T) {
	t.Parallel()

	b, _, _ := newBuffer(MinBufferBytes)
	stopped := make(chan struct{})
	close(stopped)
	for name, a := range map[string]*api{
		"hold time": newAPI(b, time.Millisecond, nil),
		"stop":      newAPI(b, time.Hour, stopped),
	} {
		if body := await(t, startFetch(a)).Body.String(); !strings.Contains(body, `"items":[]`) {
			t.Errorf("%s: answer = %s, want no items", name, body)
		}
	}
}

func TestHoldTime_LeavesRoomBelowTheWriteTimeout(t *testing.T) {
	t.Parallel()

	if got := newHTTPServer(slog.New(slog.DiscardHandler)).WriteTimeout; holdTime >= got {
		t.Errorf("holdTime = %s is not below the write timeout %s", holdTime, got)
	}
}

// The collector decodes answers against the same file.
func TestAPI_AnswerMatchesTheGoldenFile(t *testing.T) {
	t.Parallel()

	b, c, _ := newBuffer(MinBufferBytes)
	b.epoch = "6f1c2a9e-3b7d-4e15-9a60-1d8f5c4b2e07"
	r := request()
	r.Method, r.UserAgent, r.Referer, r.AcceptLanguage, r.Body = "POST", "curl/8", "https://www.example.com/", "de", `{"a":1}`
	queue(t, b, r)
	q := query()
	q.Prefix = "vpn"
	queueQuery(t, b, q)
	if _, err := b.Trigger().RecordSession(t.Context(), make([]byte, 32), session(`{"version":3,"type":"session","session_id":"0123456789abcdef0123456789abcdef","age_ms":1500,"duration_ms":4200,"client_ip":"203.0.113.9","port":22,"attempts":[{"username":"root","password":"letmein1"}]}`)); err != nil {
		t.Fatal(err)
	}
	queueHeartbeat(t, b, make([]byte, 32), `{"version":3,"type":"heartbeat"}`)
	r2 := request()
	r2.ClientIP = trigger.Request{}.ClientIP
	queue(t, b, r2)
	c.advance(2 * time.Second)

	got := call(newAPI(b, 0, nil), http.MethodGet, ItemsPath, "Bearer "+testSecret).Body.Bytes()
	var indented bytes.Buffer
	if err := json.Indent(&indented, got, "", "  "); err != nil {
		t.Fatal(err)
	}
	indented.WriteByte('\n')
	const golden = "testdata/response.json"
	if *update {
		if err := os.WriteFile(golden, indented.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(indented.Bytes(), want) {
		t.Errorf("answer = %s\nwant %s", indented.Bytes(), want)
	}
}

// A client that is gone gets no answer, and with that nothing counts as sent to
// it. Without a wait, the fetch would answer at once.
func TestAPI_AFetchWithoutEntriesWaitsUntilTheClientIsGone(t *testing.T) {
	t.Parallel()

	b, _, _ := newBuffer(MinBufferBytes)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, ItemsPath, nil)
	r.Header.Set("Authorization", "Bearer "+testSecret)
	w := httptest.NewRecorder()
	newAPI(b, time.Hour, nil).ServeHTTP(w, r)
	if w.Body.Len() != 0 {
		t.Errorf("answer = %s, want none", w.Body)
	}
}
