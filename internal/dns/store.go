// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package dns

import (
	"context"
	"fmt"
	"net/netip"

	"nyktus.org/nyktus/internal/platform/db"
)

// RecordFunction is the signature of the database function through which a Store
// records queries, the only privilege of the DNS role, which the database role
// of the collector holds as well.
const RecordFunction = "public.record_dns_query(text, text, text, text, text, inet, interval)"

// Store records queries through the database function record_dns_query.
type Store struct {
	q db.Querier
}

// NewStore returns a Store that works on q.
func NewStore(q db.Querier) *Store {
	if q == nil {
		panic("dns: nil querier")
	}
	return &Store{q: q}
}

// CheckPrivileges returns db.ErrRolePrivileges unless the connected role can
// record queries and do nothing else, as a member of nyktus_dns.
func CheckPrivileges(ctx context.Context, q db.Querier) error {
	return db.CheckFunctionOnly(ctx, q, "nyktus_dns", RecordFunction)
}

// Record implements Recorder. It refuses a query that does not have the form
// of one that the handler builds, before it reaches the database, so that what
// the collector records from an edge is checked like what the DNS role sends.
func (s *Store) Record(ctx context.Context, q Query) (Result, error) {
	if err := q.Validate(); err != nil {
		return Result{}, fmt.Errorf("record query: %w", err)
	}
	var ip *netip.Addr
	if q.Resolver.IsValid() {
		ip = &q.Resolver
	}
	var (
		outcome      string
		honeytokenID *string
	)
	err := s.q.QueryRow(ctx, `
SELECT outcome, honeytoken_id
FROM public.record_dns_query($1, $2, $3, $4, $5, $6, $7)`,
		q.Value, q.Zone, q.Prefix, q.QType, q.Transport, ip, db.Delay(q.ReceivedAt),
	).Scan(&outcome, &honeytokenID)
	if err != nil {
		return Result{}, fmt.Errorf("record query: %w", err)
	}

	res := Result{Outcome: Outcome(outcome)}
	switch res.Outcome {
	case OutcomeUnknown, OutcomeDisabled, OutcomeRecorded, OutcomeLimited:
	default:
		return Result{}, fmt.Errorf("record query: unexpected outcome %q", outcome)
	}
	if honeytokenID != nil {
		res.HoneytokenID = *honeytokenID
	}
	return res, nil
}
