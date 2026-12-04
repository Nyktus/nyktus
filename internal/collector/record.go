// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package collector

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"nyktus.org/nyktus/internal/dns"
	"nyktus.org/nyktus/internal/edge"
	"nyktus.org/nyktus/internal/platform/db"
	"nyktus.org/nyktus/internal/platform/request"
	"nyktus.org/nyktus/internal/trigger"
)

// noEpoch is the epoch of a place on an edge from which nothing has been
// recorded. No edge has it.
const noEpoch = "00000000-0000-0000-0000-000000000000"

// maxAge is the oldest age of an entry that is passed on. An edge holds none
// longer, and the database keeps the delay within it.
const maxAge = time.Hour

// maxBatch is how many entries one transaction records at most; the rest of an
// answer is fetched again. Each entry has a savepoint, and beyond 64
// subtransactions of one transaction, PostgreSQL no longer keeps them where the
// snapshots of other sessions see them without a lookup, which would slow down
// every role during a backlog.
const maxBatch = 50

// position is the place of the collector on an edge: the number of the last
// entry that it recorded of the run of the edge that the epoch names.
type position struct {
	epoch string
	seq   uint64
}

// on returns the number up to which the entries of the run epoch are recorded.
func (p position) on(epoch string) uint64 {
	if p.epoch != epoch {
		return 0
	}
	return p.seq
}

func register(ctx context.Context, q db.Querier, edgeName string) error {
	_, err := q.Exec(ctx, `INSERT INTO public.edge_cursors (edge, epoch, seq) VALUES ($1, $2, 0) ON CONFLICT (edge) DO NOTHING`,
		edgeName, noEpoch)
	if err != nil {
		return fmt.Errorf("register edge %s: %w", edgeName, err)
	}
	return nil
}

// position returns the place on the edge, and stores one again if the operator
// removed it.
func (c *Collector) position(ctx context.Context, edgeName string) (position, error) {
	var p position
	err := c.db.QueryRow(ctx, `SELECT epoch::text, seq FROM public.edge_cursors WHERE edge = $1`, edgeName).Scan(&p.epoch, &p.seq)
	if errors.Is(err, pgx.ErrNoRows) {
		return position{epoch: noEpoch}, register(ctx, c.db, edgeName)
	}
	if err != nil {
		return position{}, fmt.Errorf("read place on the edge: %w", err)
	}
	return p, nil
}

// batch is what became of one answer.
type batch struct {
	tally
	// discarded means that the place moved while the collector fetched, so
	// nothing of the answer was recorded.
	discarded bool
}

// record records the first entries of a and moves the place on the edge, in one
// transaction, unless the place is no longer before, which another collector
// moved then. Every entry has a savepoint of its own: one that is at fault
// itself is skipped, so that it does not hold up the others. Any other failure
// records nothing, so that a missing grant or a schema that does not fit does
// not drop what the edge holds; the answer is fetched again.
//
// The entries lock the rows of their honeypots until the commit, in the order
// of their arrival. A deadlock with another transaction fails the batch like
// any other error, and it is repeated.
//
// An entry of a later version ends the batch with errNewerEdge. What precedes
// it is recorded and counted in the batch that is returned with the error. If
// nothing does, nothing is written, not the time of the fetch either, so that
// the edge shows as stale while it is stuck.
func (c *Collector) record(ctx context.Context, edgeName string, before position, a answer) (batch, error) {
	var b batch
	var later error
	err := pgx.BeginFunc(ctx, c.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '10s'`); err != nil {
			return err
		}
		var locked position
		err := tx.QueryRow(ctx, `SELECT epoch::text, seq FROM public.edge_cursors WHERE edge = $1 FOR UPDATE`, edgeName).
			Scan(&locked.epoch, &locked.seq)
		if err != nil {
			return fmt.Errorf("lock place on the edge: %w", err)
		}
		if locked != before {
			b.discarded = true
			return nil
		}
		// What someone else released is gone, and the place passes it, so
		// that it is reported once.
		next := position{a.Epoch, max(before.on(a.Epoch), a.Acked)}
		for i, it := range a.Items[:min(len(a.Items), maxBatch)] {
			if err := b.entry(ctx, tx, it, a.fetched); err != nil {
				err = fmt.Errorf("entry %d: %w", it.Seq, err)
				if !errors.Is(err, errNewerEdge) || i == 0 {
					return err
				}
				later = err
				break
			}
			next.seq = max(next.seq, it.Seq)
		}
		// Also without entries: the time of the last fetch is set with it.
		_, err = tx.Exec(ctx, `UPDATE public.edge_cursors SET epoch = $2, seq = $3 WHERE edge = $1`, edgeName, next.epoch, next.seq)
		if err != nil {
			return fmt.Errorf("move place on the edge: %w", err)
		}
		return nil
	})
	if err != nil {
		return batch{}, fmt.Errorf("record: %w", err)
	}
	if later != nil {
		return b, fmt.Errorf("record: %w", later)
	}
	return b, nil
}

// entry records one entry in a savepoint of tx and counts what became of it. It
// returns an error only if the batch has to fail.
func (b *batch) entry(ctx context.Context, tx pgx.Tx, it edge.Item, fetched time.Time) error {
	write, err := prepare(it, fetched)
	if errors.Is(err, errNewerEdge) {
		return err
	}
	if err != nil {
		b.skip(err.Error())
		return nil
	}
	savepoint, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	if err := write(ctx, savepoint, &b.tally); err != nil {
		if rollbackErr := savepoint.Rollback(ctx); rollbackErr != nil {
			return errors.Join(err, rollbackErr)
		}
		reason, ofEntry := fault(err)
		if !ofEntry {
			return err
		}
		b.skip(reason)
		return nil
	}
	return savepoint.Commit(ctx)
}

func (b *batch) skip(reason string) {
	b.skipped++
	b.reason = reason
}

// fault reports whether an error is the entry's own, so that repeating it
// would fail again, and names it without anything of the entry: the checks of
// the stores, and what the database refuses as bad data (class 22) or as a
// violated constraint (class 23).
func fault(err error) (reason string, ofEntry bool) {
	switch {
	case errors.Is(err, trigger.ErrInvalidRequest), errors.Is(err, dns.ErrInvalidQuery):
		// These name a field, never its content.
		return err.Error(), true
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (strings.HasPrefix(pgErr.Code, "22") || strings.HasPrefix(pgErr.Code, "23")) {
		return strings.TrimSpace("refused by the database: SQLSTATE " + pgErr.Code + " " + pgErr.ConstraintName), true
	}
	return "", false
}

// writeFunc records a prepared entry through q and counts the outcome.
type writeFunc func(ctx context.Context, q db.Querier, t *tally) error

// Why an entry is not in a form that can be recorded. The texts are logged, so
// they hold nothing of the entry.
var (
	errKind    = errors.New("not exactly one of request, query and report")
	errAddress = errors.New("unreadable address")
	errReport  = errors.New("report that the trigger would not accept")
)

// errNewerEdge means that an entry has a form that only a later version knows.
// It is not skipped: the place stops before it, so that the edge keeps it, and
// with it what comes after, until the collector is updated. An edge releases
// its entries in order only.
var errNewerEdge = errors.New("report of a later version; the collector must be at least as new as the edge")

// prepare turns an entry into what records it. The entry was received as long
// before it was fetched as the edge says, and the time it waits here until it
// is written is added by the stores, with the monotonic clock of this process.
func prepare(it edge.Item, fetched time.Time) (writeFunc, error) {
	kinds := 0
	for _, set := range []bool{it.Request != nil, it.Query != nil, it.Report != nil} {
		if set {
			kinds++
		}
	}
	if kinds != 1 {
		return nil, errKind
	}
	// Bounded before it is multiplied, so that no number overflows.
	age := time.Duration(min(max(it.AgeMS, 0), maxAge.Milliseconds())) * time.Millisecond
	received := fetched.Add(-age)

	switch {
	case it.Request != nil:
		w := it.Request
		ip, err := address(w.ClientIP)
		if err != nil {
			return nil, err
		}
		r := trigger.Request{
			Values: w.Values, Method: w.Method, ClientIP: ip, UserAgent: w.UserAgent, Referer: w.Referer,
			AcceptLanguage: w.AcceptLanguage, Body: w.Body, ReceivedAt: received,
		}
		return func(ctx context.Context, q db.Querier, t *tally) error {
			res, err := trigger.NewStore(q).Record(ctx, r)
			if err != nil {
				return err
			}
			t.count(string(res.Outcome))
			return nil
		}, nil
	case it.Query != nil:
		w := it.Query
		ip, err := address(w.Resolver)
		if err != nil {
			return nil, err
		}
		query := dns.Query{
			Value: w.Value, Zone: w.Zone, Prefix: w.Prefix, QType: w.QType, Transport: w.Transport, Resolver: ip,
			ReceivedAt: received,
		}
		return func(ctx context.Context, q db.Querier, t *tally) error {
			res, err := dns.NewStore(q).Record(ctx, query)
			if err != nil {
				return err
			}
			t.count(string(res.Outcome))
			return nil
		}, nil
	default:
		return prepareReport(*it.Report, received)
	}
}

// prepareReport decodes the bytes of a report on the same path as the trigger.
func prepareReport(w edge.Report, received time.Time) (writeFunc, error) {
	if len(w.SecretHash) != sha256.Size || len(w.Body) > trigger.MaxReportBytes {
		return nil, errReport
	}
	report, err := trigger.DecodeReport(w.Body)
	if errors.Is(err, trigger.ErrNewerVersion) {
		return nil, errNewerEdge
	}
	if err != nil {
		return nil, errReport
	}
	if report.Heartbeat != nil {
		h := *report.Heartbeat
		h.ReceivedAt = received
		return func(ctx context.Context, q db.Querier, t *tally) error {
			res, err := trigger.NewStore(q).RecordHeartbeat(ctx, w.SecretHash, h)
			if err != nil {
				return err
			}
			// A heartbeat records no event.
			if res.Outcome == trigger.ReportRecorded {
				t.heartbeats++
			} else {
				t.count(string(res.Outcome))
			}
			return nil
		}, nil
	}
	s := *report.Session
	// The age of the session stays what the sensor said; the database adds the
	// wait to it.
	s.ReceivedAt = received
	return func(ctx context.Context, q db.Querier, t *tally) error {
		res, err := trigger.NewStore(q).RecordSession(ctx, w.SecretHash, s)
		if err != nil {
			return err
		}
		t.count(string(res.Outcome))
		return nil
	}, nil
}

// count counts an outcome of one of the recording functions. The stores refuse
// every other.
func (t *tally) count(outcome string) {
	switch trigger.ReportOutcome(outcome) {
	case trigger.ReportRecorded:
		t.recorded++
	case trigger.ReportUnknown:
		t.unknown++
	case trigger.ReportDisabled:
		t.disabled++
	case trigger.ReportLimited:
		t.limited++
	case trigger.ReportDuplicate:
		t.duplicate++
	case trigger.ReportInvalid:
		t.invalid++
	case trigger.ReportQueued, trigger.ReportDropped:
		// Outcomes of an edge, not of the database.
	}
}

// address reads an address of an entry, empty if it is unknown, in the one form
// in which the trigger records addresses. A zone is any text that the edge
// chose, so it is dropped.
func address(s string) (netip.Addr, error) {
	if s == "" {
		return netip.Addr{}, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, errAddress
	}
	return request.CanonicalAddr(a), nil
}
