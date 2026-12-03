// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package dns

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/miekg/dns"

	"nyktus.org/nyktus/internal/platform/db"
)

func validQuery() Query {
	return Query{Value: value, Zone: zone, Prefix: "vpn.db?1", QType: "A", Transport: "udp", Resolver: netip.MustParseAddr("198.51.100.53")}
}

func TestQueryValidate_AcceptsWhatTheHandlerBuilds(t *testing.T) {
	t.Parallel()
	label := strings.Repeat(`\000`, 63)
	longest := prefixOf([]string{label, label, label, label})
	if len(longest) != maxPrefixLength {
		t.Fatalf("prefix of %d bytes, want the longest", len(longest))
	}
	for name, change := range map[string]func(*Query){
		"usual":          func(*Query) {},
		"no prefix":      func(q *Query) { q.Prefix = "" },
		"longest prefix": func(q *Query) { q.Prefix = longest },
		"every character of a prefix": func(q *Query) {
			q.Prefix = prefixOf([]string{"Az09-_", `a\.b\255`})
		},
		"longest zone":        func(q *Query) { q.Zone = strings.Repeat(strings.Repeat("z", 63)+".", 3) + "example1" },
		"zone with hyphens":   func(q *Query) { q.Zone = "a-b.example.com" },
		"type without a name": func(q *Query) { q.QType = qtypeName(65280) },
		"type zero":           func(q *Query) { q.QType = qtypeName(0) },
		"type with a hyphen":  func(q *Query) { q.QType = qtypeName(dns.TypeNSAPPTR) },
		"zone transfer":       func(q *Query) { q.QType = qtypeName(dns.TypeAXFR) },
		"tcp":                 func(q *Query) { q.Transport = "tcp" },
		"no resolver":         func(q *Query) { q.Resolver = netip.Addr{} },
	} {
		q := validQuery()
		change(&q)
		if err := q.Validate(); err != nil {
			t.Errorf("%s: Validate() = %v, want nil", name, err)
		}
	}
}

// Every clause of the rule has a case that only it refuses.
func TestQueryValidate_RefusesWhatTheHandlerNeverBuilds(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		change func(*Query)
	}{
		{"value in upper case", func(q *Query) { q.Value = strings.ToUpper(value) }},
		{"value too long", func(q *Query) { q.Value += "a" }},
		{"zone with a trailing dot", func(q *Query) { q.Zone += "." }},
		{"zone in upper case", func(q *Query) { q.Zone = "D.example.com" }},
		{"zone of one label", func(q *Query) { q.Zone = "com" }},
		{"zone with an empty label", func(q *Query) { q.Zone = "d..example.com" }},
		{"zone with a label too long", func(q *Query) { q.Zone = strings.Repeat("z", 64) + ".com" }},
		{"zone too long", func(q *Query) { q.Zone = strings.Repeat(strings.Repeat("z", 63)+".", 3) + "example12" }},
		{"zone with a leading hyphen", func(q *Query) { q.Zone = "-d.example.com" }},
		{"zone with a trailing hyphen", func(q *Query) { q.Zone = "d-.example.com" }},
		{"zone with an underscore", func(q *Query) { q.Zone = "_d.example.com" }},
		{"zone that is an address", func(q *Query) { q.Zone = "192.0.2.1" }},
		{"prefix with an upper case letter", func(q *Query) { q.Prefix = "Vpn" }},
		{"prefix with markup", func(q *Query) { q.Prefix = "<b>" }},
		{"prefix with an empty label", func(q *Query) { q.Prefix = "a..b" }},
		{"prefix with a trailing dot", func(q *Query) { q.Prefix = "a." }},
		{"prefix too long", func(q *Query) { q.Prefix = strings.Repeat("a", maxPrefixLength+1) }},
		{"type in lower case", func(q *Query) { q.QType = "a" }},
		{"type by number although it has a name", func(q *Query) { q.QType = "TYPE1" }},
		{"type number with a leading zero", func(q *Query) { q.QType = "TYPE065280" }},
		{"type number beyond 16 bits", func(q *Query) { q.QType = "TYPE65536" }},
		{"type as a bare number", func(q *Query) { q.QType = "1" }},
		{"type None", func(q *Query) { q.QType = "None" }},
		{"empty type", func(q *Query) { q.QType = "" }},
		{"unknown transport", func(q *Query) { q.Transport = "doh" }},
		{"transport in upper case", func(q *Query) { q.Transport = "UDP" }},
	} {
		q := validQuery()
		tt.change(&q)
		if err := q.Validate(); !errors.Is(err, ErrInvalidQuery) {
			t.Errorf("%s: Validate() = %v, want %v", tt.name, err, ErrInvalidQuery)
		}
	}
}

// The error of a refused query names the field, never what the client sent,
// which may hold the value of a honeytoken.
func TestQueryValidate_ErrorHoldsNoContent(t *testing.T) {
	t.Parallel()
	const secret = "secretpart"
	for name, change := range map[string]func(*Query){
		"value":  func(q *Query) { q.Value = secret },
		"prefix": func(q *Query) { q.Prefix = secret + "<" },
	} {
		q := validQuery()
		change(&q)
		if err := q.Validate(); err == nil || strings.Contains(err.Error(), secret) {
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
	q.t.Error("the store reached the database with an invalid query")
	return errRow{}
}

type errRow struct{}

func (errRow) Scan(...any) error { return errors.New("no row") }

// The store checks a query before the database sees it, so that the collector
// records nothing that the DNS role would not send.
func TestStore_RefusesAnInvalidQueryBeforeTheDatabase(t *testing.T) {
	t.Parallel()
	s := NewStore(unusedQuerier{t: t})
	q := validQuery()
	q.Prefix = "<b>"
	if _, err := s.Record(t.Context(), q); !errors.Is(err, ErrInvalidQuery) {
		t.Errorf("Record() error = %v, want %v", err, ErrInvalidQuery)
	}
}

// validatingRecorder fails the test for every query that the handler builds and
// Query.Validate refuses, so that every test of the handler checks that the
// rule fits what the handler sends.
type validatingRecorder struct {
	t     *testing.T
	inner Recorder
}

func (v validatingRecorder) Record(ctx context.Context, q Query) (Result, error) {
	if err := q.Validate(); err != nil {
		v.t.Errorf("the handler built a query that Validate refuses: %v", err)
	}
	return v.inner.Record(ctx, q)
}
