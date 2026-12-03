// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package trigger

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"nyktus.org/nyktus/internal/platform/db"
)

// validRequest returns a request of the form that the handler builds, with
// every field set and each at its longest.
func validRequest() Request {
	return Request{
		Values:         []string{value, strings.Repeat("a", triggerValueLength)},
		Method:         http.MethodPost,
		ClientIP:       netip.MustParseAddr("198.51.100.7"),
		UserAgent:      strings.Repeat("u", maxUserAgentBytes),
		Referer:        strings.Repeat("r", maxRefererBytes),
		AcceptLanguage: strings.Repeat("l", maxAcceptLanguageBytes),
		Body:           strings.Repeat("b", maxBodyExcerptBytes),
	}
}

func TestRequestValidate_AcceptsWhatTheHandlerBuilds(t *testing.T) {
	t.Parallel()
	eight := make([]string, maxCandidates)
	for i := range eight {
		eight[i] = strings.Repeat(string(rune('a'+i)), triggerValueLength)
	}
	for name, change := range map[string]func(*Request){
		"longest fields":       func(*Request) {},
		"most values":          func(r *Request) { r.Values = eight },
		"no headers":           func(r *Request) { r.UserAgent, r.Referer, r.AcceptLanguage = "", "", "" },
		"GET":                  func(r *Request) { r.Method, r.Body = http.MethodGet, "" },
		"HEAD":                 func(r *Request) { r.Method, r.Body = http.MethodHead, "" },
		"no address":           func(r *Request) { r.ClientIP = netip.Addr{} },
		"replacement and more": func(r *Request) { r.UserAgent = "\ufffd \u00e4 \U0001F600" },
		"cut multibyte excerpt": func(r *Request) {
			r.Body = untrusted(strings.Repeat("\u00e4", maxBodyExcerptBytes), maxBodyExcerptBytes)
		},
	} {
		r := validRequest()
		change(&r)
		if err := r.Validate(); err != nil {
			t.Errorf("%s: Validate() = %v, want nil", name, err)
		}
	}
}

// Every clause of the rule has a case that only it refuses.
func TestRequestValidate_RefusesWhatTheHandlerNeverBuilds(t *testing.T) {
	t.Parallel()
	nine := make([]string, maxCandidates+1)
	for i := range nine {
		nine[i] = strings.Repeat(string(rune('a'+i)), triggerValueLength)
	}
	for _, tt := range []struct {
		name   string
		change func(*Request)
	}{
		{"no value", func(r *Request) { r.Values = nil }},
		{"more values than the trigger sends", func(r *Request) { r.Values = nine }},
		{"value in upper case", func(r *Request) { r.Values[1] = strings.ToUpper(r.Values[1]) }},
		{"value too short", func(r *Request) { r.Values[1] = r.Values[1][1:] }},
		{"value outside the alphabet", func(r *Request) { r.Values[1] = strings.Repeat("1", triggerValueLength) }},
		{"repeated value", func(r *Request) { r.Values[1] = r.Values[0] }},
		{"unrecorded method", func(r *Request) { r.Method, r.Body = http.MethodPut, "" }},
		{"method in lower case", func(r *Request) { r.Method = "post" }},
		{"user agent too long", func(r *Request) { r.UserAgent += "u" }},
		{"user agent with a control character", func(r *Request) { r.UserAgent = "a\x01b" }},
		{"referer too long", func(r *Request) { r.Referer += "r" }},
		{"referer reordering text", func(r *Request) { r.Referer = "https://a\u202eb" }},
		{"accept language too long", func(r *Request) { r.AcceptLanguage += "l" }},
		{"accept language invalid UTF-8", func(r *Request) { r.AcceptLanguage = "de\xff" }},
		{"body of a GET", func(r *Request) { r.Method, r.Body = http.MethodGet, "b" }},
		{"body too long", func(r *Request) { r.Body += "b" }},
		{"body with a line break", func(r *Request) { r.Body = "a\nb" }},
	} {
		r := validRequest()
		tt.change(&r)
		if err := r.Validate(); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: Validate() = %v, want %v", tt.name, err, ErrInvalidRequest)
		}
	}
}

// The error of a refused request names the field, never what the client sent,
// which may hold the value of a honeytoken.
func TestRequestValidate_ErrorHoldsNoContent(t *testing.T) {
	t.Parallel()
	const secret = "secretpart"
	for name, change := range map[string]func(*Request){
		"value":      func(r *Request) { r.Values = []string{secret + value} },
		"user agent": func(r *Request) { r.UserAgent = secret + "\x01" },
	} {
		r := validRequest()
		change(&r)
		if err := r.Validate(); err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: Validate() = %v, want an error without the content", name, err)
		}
	}
}

// unusedQuerier fails the test when the store reaches the database.
type unusedQuerier struct {
	db.Querier
	t *testing.T
}

func (q unusedQuerier) QueryRow(context.Context, string, ...any) pgx.Row {
	q.t.Error("the store reached the database with an invalid request")
	return errRow{}
}

type errRow struct{}

func (errRow) Scan(...any) error { return errors.New("no row") }

// The store checks a request before the database sees it, so that the
// collector records nothing that the trigger would not send.
func TestStore_RefusesAnInvalidRequestBeforeTheDatabase(t *testing.T) {
	t.Parallel()
	s := NewStore(unusedQuerier{t: t})
	r := validRequest()
	r.Body = "a\nb"
	if _, err := s.Record(t.Context(), r); !errors.Is(err, ErrInvalidRequest) {
		t.Errorf("Record() error = %v, want %v", err, ErrInvalidRequest)
	}
}
