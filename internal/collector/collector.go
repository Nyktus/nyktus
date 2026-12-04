// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package collector fetches what edges buffered and records it, through the
// database functions of the trigger and the DNS role.
//
// An edge is a trigger or DNS role without a database, such as in a perimeter
// network that may open no connection inwards (see package edge). The collector
// runs inside and is the only side that connects. An edge is reached from the
// internet and may be taken over, so every entry is checked again like what the
// trigger sends, and nothing of what became of it goes back to the edge, only
// up to which number its entries arrived.
//
// Every entry is recorded once. The place on each edge is kept in edge_cursors
// and moved in the transaction that records the entries, and the edge forgets
// them only when the next fetch asks for those after that place. Several
// collectors may fetch from the same edges: they fetch without a transaction,
// and one that finds the place moved meanwhile discards what it fetched.
package collector

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"nyktus.org/nyktus/internal/dns"
	"nyktus.org/nyktus/internal/platform/db"
	"nyktus.org/nyktus/internal/trigger"
)

const (
	// minBackoff and maxBackoff bound the wait after a failed pull, which
	// doubles from one to the other. The longest one is short against the hour
	// that an edge holds its entries.
	minBackoff = time.Second
	maxBackoff = 30 * time.Second
	// idleInterval is the least time between two fetches of which the first
	// brought nothing. An edge holds such a fetch until it has an entry; one
	// that does not, such as while it stops, is not asked in a tight loop.
	idleInterval = time.Second
	// recordTimeout bounds the recording of one answer. A stop does not cancel
	// it, so that what was fetched is recorded.
	recordTimeout = 30 * time.Second
	// logInterval is how often at most the counts of an edge are logged.
	logInterval = time.Minute
)

// Database is a pool of connections of the collector's database role.
type Database interface {
	db.Querier
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Edge is an edge to fetch from.
type Edge struct {
	// Name identifies the edge in the database and in the log.
	Name string
	// URL is the address of its fetch API, such as "https://edge:8443".
	URL string
}

// Options configure a Collector.
type Options struct {
	Logger *slog.Logger
	DB     Database
	Edges  []Edge
	// Secret is the secret with which the collector fetches.
	Secret string
	// RootCAs are the certificates against which those of the edges are
	// checked, or nil for those of the system.
	RootCAs *x509.CertPool
}

// Collector fetches from its edges and records what it fetched.
type Collector struct {
	logger *slog.Logger
	db     Database
	edges  []Edge
	secret string
	client *http.Client
	now    func() time.Time
	after  func(time.Duration) <-chan time.Time
}

// New returns a Collector. Register must succeed before Run.
func New(o Options) *Collector {
	if o.Logger == nil || o.DB == nil || len(o.Edges) == 0 || o.Secret == "" {
		panic("collector: missing logger, database, edge or secret")
	}
	return &Collector{
		logger: o.Logger, db: o.DB, edges: o.Edges, secret: o.Secret, client: newHTTPClient(o.RootCAs),
		now: time.Now, after: time.After,
	}
}

// CheckPrivileges returns db.ErrRolePrivileges unless the connected role can
// record what edges buffered, keep its place on them and do nothing else, as a
// member of nyktus_collector.
func CheckPrivileges(ctx context.Context, q db.Querier) error {
	return db.CheckScope(ctx, q, db.Scope{
		GroupRole: "nyktus_collector",
		Tables:    []string{"edge_cursors"},
		Functions: append(trigger.RecordFunctions(), dns.RecordFunction),
	})
}

// Register stores a place on every edge that has none, so that an edge that
// was never reached shows in the metrics like one that no longer is.
func (c *Collector) Register(ctx context.Context) error {
	for _, e := range c.edges {
		if err := register(ctx, c.db, e.Name); err != nil {
			return err
		}
	}
	return nil
}

// Run fetches from every edge until ctx is canceled and what was fetched is
// recorded.
func (c *Collector) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, e := range c.edges {
		wg.Go(func() { c.follow(ctx, e) })
	}
	wg.Wait()
}

// follow pulls from one edge after another until ctx is canceled.
func (c *Collector) follow(ctx context.Context, e Edge) {
	var counts tally
	logged := c.now()
	defer func() { c.flush(context.WithoutCancel(ctx), e, &counts) }()

	backoff := minBackoff
	for ctx.Err() == nil {
		start := c.now()
		n, err := c.pull(ctx, e, &counts)
		var wait time.Duration
		switch {
		case errors.Is(err, context.Canceled) && ctx.Err() != nil:
			return
		case err != nil:
			c.logger.ErrorContext(ctx, "collector: pulling failed", slog.String("edge", e.Name), slog.Any("error", err))
			wait = backoff
			backoff = min(2*backoff, maxBackoff)
		case n == 0:
			backoff = minBackoff
			wait = idleInterval - c.now().Sub(start)
		default:
			// More may wait.
			backoff = minBackoff
		}
		if c.now().Sub(logged) >= logInterval {
			c.flush(ctx, e, &counts)
			logged = c.now()
		}
		if wait > 0 {
			select {
			case <-c.after(wait):
			case <-ctx.Done():
			}
		}
	}
}

// pull fetches the entries after the place of the collector on e once and
// records them. It returns how many the edge sent.
func (c *Collector) pull(ctx context.Context, e Edge, counts *tally) (int, error) {
	before, err := c.position(ctx, e.Name)
	if err != nil {
		return 0, err
	}
	// No transaction waits for the edge, which may hold the fetch for long.
	a, err := c.fetch(ctx, e, before)
	if err != nil {
		return 0, err
	}
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	b, err := c.record(recordCtx, e.Name, before, a)
	// With errNewerEdge, what preceded the entry was committed and is told
	// like any other batch before the error.
	if err != nil && b.tally == (tally{}) {
		return 0, err
	}
	if b.discarded {
		c.logger.DebugContext(ctx, "collector: another collector recorded first", slog.String("edge", e.Name))
		return len(a.Items), nil
	}

	// Logged after the commit, so that a batch that is repeated is told once.
	if before.epoch != noEpoch && before.epoch != a.Epoch {
		c.logger.WarnContext(ctx, "collector: edge restarted, entries that were not fetched are lost",
			slog.String("edge", e.Name))
	}
	switch recorded := before.on(a.Epoch); {
	case a.Acked <= recorded:
	case before.epoch == noEpoch:
		// Also after an edge was renamed or the database was created anew,
		// while the edge kept running.
		c.logger.WarnContext(ctx, "collector: entries were released before the first fetch", slog.String("edge", e.Name),
			slog.Uint64("released_up_to", a.Acked))
	default:
		c.logger.ErrorContext(ctx, "collector: entries released by someone else", slog.String("edge", e.Name),
			slog.Uint64("recorded_up_to", recorded), slog.Uint64("released_up_to", a.Acked))
	}
	counts.add(b.tally)
	return len(a.Items), err
}

// tally counts what became of entries. Edges and attackers decide how many
// there are, so they are logged as counts only.
type tally struct {
	recorded, heartbeats, unknown, disabled, limited, duplicate, invalid, skipped int
	// reason is why the last skipped entry was skipped, a text without
	// anything of the entry.
	reason string
}

func (t *tally) add(o tally) {
	t.recorded += o.recorded
	t.heartbeats += o.heartbeats
	t.unknown += o.unknown
	t.disabled += o.disabled
	t.limited += o.limited
	t.duplicate += o.duplicate
	t.invalid += o.invalid
	t.skipped += o.skipped
	if o.reason != "" {
		t.reason = o.reason
	}
}

// flush logs the counts of an edge, if there are any, and resets them.
func (c *Collector) flush(ctx context.Context, e Edge, t *tally) {
	if t.recorded+t.heartbeats+t.unknown+t.disabled+t.limited+t.duplicate+t.invalid > 0 {
		c.logger.InfoContext(ctx, "collector: entries", slog.String("edge", e.Name),
			slog.Int("recorded", t.recorded), slog.Int("heartbeats", t.heartbeats), slog.Int("unknown", t.unknown),
			slog.Int("disabled", t.disabled), slog.Int("limited", t.limited), slog.Int("duplicate", t.duplicate),
			slog.Int("invalid", t.invalid))
	}
	if t.skipped > 0 {
		c.logger.ErrorContext(ctx, "collector: entries skipped", slog.String("edge", e.Name),
			slog.Int("entries", t.skipped), slog.String("reason", t.reason))
	}
	*t = tally{}
}
