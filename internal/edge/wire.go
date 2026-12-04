// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package edge

import (
	"net/netip"
	"time"
)

// ItemsPath is the one path of the API of an edge. A change of the form of its
// answer needs a new version in the path, because the collector decodes it
// strictly.
const ItemsPath = "/v1/items"

// Limits of one answer. The collector bounds what it reads by them.
const (
	MaxItems         = 100
	MaxResponseBytes = 4 << 20
)

// Response is the answer of an edge to a fetch.
type Response struct {
	// Epoch names the run of the edge. Numbers count within it.
	Epoch string `json:"epoch"`
	// Acked is the highest number that any fetch has released, including the
	// one that is answered. A number beyond what the collector has recorded
	// means that someone else fetched with its secret.
	Acked uint64 `json:"acked"`
	// Items are the oldest entries that wait, in the order of their numbers.
	// Numbers are not consecutive: an entry that grew too old or a heartbeat
	// that a newer one replaced leaves a gap.
	Items []Item `json:"items"`
}

// Item is one entry: exactly one of Request, Query and Report is set.
type Item struct {
	Seq uint64 `json:"seq"`
	// AgeMS is how long the entry had waited when the answer was written.
	AgeMS   int64    `json:"age_ms"`
	Request *Request `json:"request,omitempty"`
	Query   *Query   `json:"query,omitempty"`
	Report  *Report  `json:"report,omitempty"`
}

// Request is a request of a trigger, see trigger.Request.
type Request struct {
	Values         []string `json:"values"`
	Method         string   `json:"method"`
	ClientIP       string   `json:"client_ip"`
	UserAgent      string   `json:"user_agent"`
	Referer        string   `json:"referer"`
	AcceptLanguage string   `json:"accept_language"`
	Body           string   `json:"body"`
}

// Query is a query of the DNS role, see dns.Query.
type Query struct {
	Value     string `json:"value"`
	Zone      string `json:"zone"`
	Prefix    string `json:"prefix"`
	QType     string `json:"qtype"`
	Transport string `json:"transport"`
	Resolver  string `json:"resolver"`
}

// Report is a report of a sensor as it arrived, for trigger.DecodeReport.
type Report struct {
	SecretHash []byte `json:"secret_hash"`
	Body       []byte `json:"body"`
}

// item returns the form of e in an answer written at now.
func (e *entry) item(now time.Time) Item {
	it := Item{Seq: e.seq, AgeMS: max(now.Sub(e.arrived).Milliseconds(), 0)}
	switch {
	case e.request != nil:
		r := e.request
		it.Request = &Request{
			Values: r.Values, Method: r.Method, ClientIP: addr(r.ClientIP), UserAgent: r.UserAgent,
			Referer: r.Referer, AcceptLanguage: r.AcceptLanguage, Body: r.Body,
		}
	case e.query != nil:
		q := e.query
		it.Query = &Query{
			Value: q.Value, Zone: q.Zone, Prefix: q.Prefix, QType: q.QType, Transport: q.Transport, Resolver: addr(q.Resolver),
		}
	default:
		it.Report = &Report{SecretHash: e.report.secretHash[:], Body: e.report.body}
	}
	return it
}

// addr returns an address as text, or "" if it is unknown.
func addr(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}
