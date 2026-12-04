// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"nyktus.org/nyktus/internal/platform/db"
	"nyktus.org/nyktus/internal/platform/dbtest"
	"nyktus.org/nyktus/internal/platform/schematest"
)

// collectorFunctions are the functions that the collector may execute: those of
// the trigger and the DNS role, through which it records what an edge buffered.
var collectorFunctions = append(slices.Clone(triggerFunctions), dnsFunctions...)

// collectorTablePrivileges are what rolePrivileges reports for the cursors of
// the collector, its only table.
var collectorTablePrivileges = []string{"edge_cursors: INSERT", "edge_cursors: SELECT", "edge_cursors: UPDATE"}

const insertCursor = "INSERT INTO edge_cursors (edge, epoch, seq) VALUES ('dmz-1', gen_random_uuid(), 0)"

func TestCollectorRole_PassesLeastPrivilegeCheck(t *testing.T) {
	t.Parallel()

	_, collectorURL := schematest.Collector(t)
	if err := db.CheckLeastPrivilege(t.Context(), schematest.Open(t, collectorURL)); err != nil {
		t.Errorf("CheckLeastPrivilege() error = %v, want nil", err)
	}
}

// The collector writes what an edge buffered, which may come from a host that an
// attacker took over. Like the trigger it reads no inventory and writes events
// only through the functions, so it can record entries but never list them.
func TestCollectorRole_CannotReadTheInventory(t *testing.T) {
	t.Parallel()

	ownerURL, collectorURL := schematest.Collector(t)
	tables := relations(t, ownerURL)
	if len(tables) < 10 {
		t.Fatalf("found %d tables, want the whole schema", len(tables))
	}

	pool := schematest.Open(t, collectorURL)
	for _, table := range tables {
		ident := pgx.Identifier{"public", table}.Sanitize()
		statements := []string{"DELETE FROM " + ident, "TRUNCATE " + ident}
		if table != "edge_cursors" {
			statements = append(statements, "SELECT count(*) FROM "+ident)
		}
		for _, statement := range statements {
			expectDenied(t, pool, statement)
		}
	}
	for _, statement := range []string{
		recordRequest,
		recordQuery,
		"SELECT * FROM public.record_honeypot_heartbeat('\\x00', NULL, NULL)",
	} {
		if _, err := pool.Exec(t.Context(), statement); err != nil {
			t.Errorf("%s: error = %v, want nil", statement, err)
		}
	}
}

func TestCollectorRole_HasNoPrivilegesBeyondItsGrants(t *testing.T) {
	t.Parallel()

	dbURL := schematest.New(t)
	if held := sorted(rolePrivileges(t, dbURL, schematest.CollectorRole, collectorFunctions...)); !slices.Equal(held, collectorTablePrivileges) {
		t.Errorf("nyktus_collector holds %v, want %v beyond EXECUTE on its four functions", held, collectorTablePrivileges)
	}
	// Without exceptions, the query must find the granted functions, so that
	// an empty list never hides every function.
	held := rolePrivileges(t, dbURL, schematest.CollectorRole)
	if len(held) != len(collectorFunctions)+len(collectorTablePrivileges) {
		t.Errorf("nyktus_collector holds %v without exceptions, want EXECUTE on %v and %v", held, collectorFunctions, collectorTablePrivileges)
	}
}

// The collector moves its place on an edge, forward only on the same run of the
// edge, but the time of the last fetch, by which an edge that is no longer
// reached shows, comes from the database, and a cursor is never removed.
func TestCollectorRole_MovesItsCursorsButNotTheTimeOfAFetch(t *testing.T) {
	t.Parallel()

	ownerURL, collectorURL := schematest.Collector(t)
	owner := schematest.Open(t, ownerURL)
	pool := schematest.Open(t, collectorURL)

	if _, err := pool.Exec(t.Context(), insertCursor); err != nil {
		t.Fatalf("insert cursor: %v", err)
	}
	// A place that was only stored has no fetch.
	var never bool
	if err := owner.QueryRow(t.Context(), "SELECT pulled_at = '-infinity' FROM edge_cursors").Scan(&never); err != nil {
		t.Fatalf("query cursor: %v", err)
	}
	if !never {
		t.Error("a stored place counts as fetched")
	}
	// The time of the fetch moves with every change, also one that keeps the
	// number, as a fetch that found nothing does. The trigger would overwrite
	// the time that the owner sets back, so it is off for that update only.
	dbtest.Exec(t, ownerURL,
		"ALTER TABLE edge_cursors DISABLE TRIGGER edge_cursors_move",
		"UPDATE edge_cursors SET pulled_at = clock_timestamp() - interval '1 hour'",
		"ALTER TABLE edge_cursors ENABLE TRIGGER edge_cursors_move",
	)
	var age time.Duration
	if err := owner.QueryRow(t.Context(), "SELECT clock_timestamp() - pulled_at FROM edge_cursors").Scan(&age); err != nil {
		t.Fatalf("query cursor: %v", err)
	}
	if age < 59*time.Minute {
		t.Fatalf("the last fetch was %v ago after setting it back, want about an hour", age)
	}
	if _, err := pool.Exec(t.Context(), "UPDATE edge_cursors SET seq = seq WHERE edge = 'dmz-1'"); err != nil {
		t.Fatalf("update cursor: %v", err)
	}
	if err := owner.QueryRow(t.Context(), "SELECT clock_timestamp() - pulled_at FROM edge_cursors").Scan(&age); err != nil {
		t.Fatalf("query cursor: %v", err)
	}
	if age < 0 || age > time.Minute {
		t.Errorf("the last fetch was %v ago, want just now", age)
	}
	if _, err := pool.Exec(t.Context(), "UPDATE edge_cursors SET epoch = gen_random_uuid(), seq = 7 WHERE edge = 'dmz-1'"); err != nil {
		t.Errorf("move cursor: %v", err)
	}
	if _, err := pool.Exec(t.Context(), "SELECT * FROM edge_cursors WHERE edge = 'dmz-1' FOR UPDATE"); err != nil {
		t.Errorf("lock cursor: %v", err)
	}
	// On the same run of an edge the cursor never moves back, because what lies
	// before it was recorded; a new run starts anew.
	_, err := pool.Exec(t.Context(), "UPDATE edge_cursors SET seq = 6 WHERE edge = 'dmz-1'")
	if pgErr := (*pgconn.PgError)(nil); !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "edge_cursors_seq_forward" {
		t.Errorf("move the cursor back: error = %v, want a violation of edge_cursors_seq_forward", err)
	}
	if _, err := pool.Exec(t.Context(), "UPDATE edge_cursors SET epoch = gen_random_uuid(), seq = 0 WHERE edge = 'dmz-1'"); err != nil {
		t.Errorf("start a new run: %v", err)
	}

	for _, statement := range []string{
		"INSERT INTO edge_cursors (edge, epoch, seq, pulled_at) VALUES ('dmz-2', gen_random_uuid(), 0, now())",
		"UPDATE edge_cursors SET pulled_at = now()",
		"UPDATE edge_cursors SET edge = 'dmz-2'",
		"DELETE FROM edge_cursors",
		"SELECT public.edge_cursors_move()",
	} {
		expectDenied(t, pool, statement)
	}
}

func TestSchema_ChecksEdgeCursors(t *testing.T) {
	t.Parallel()

	pool := schematest.Open(t, schematest.New(t))
	const insert = "INSERT INTO edge_cursors (edge, epoch, seq) VALUES ($1, gen_random_uuid(), $2)"
	for _, tt := range []struct {
		name       string
		edge       string
		seq        int64
		constraint string
	}{
		{"empty name", "", 0, "edge_cursors_edge_check"},
		{"name in upper case", "DMZ", 0, "edge_cursors_edge_check"},
		{"name with a dot", "dmz.1", 0, "edge_cursors_edge_check"},
		{"name that starts with a hyphen", "-dmz", 0, "edge_cursors_edge_check"},
		{"name that ends with a hyphen", "dmz-", 0, "edge_cursors_edge_check"},
		{"name of 64 characters", strings.Repeat("b", 64), 0, "edge_cursors_edge_check"},
		{"negative number", "dmz", -1, "edge_cursors_seq_check"},
	} {
		_, err := pool.Exec(t.Context(), insert, tt.edge, tt.seq)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != tt.constraint {
			t.Errorf("%s: error = %v, want a violation of %s", tt.name, err, tt.constraint)
		}
	}
	for _, edge := range []string{"a", "dmz-1", "0", strings.Repeat("b", 63)} {
		if _, err := pool.Exec(t.Context(), insert, edge, 0); err != nil {
			t.Errorf("edge %q: %v", edge, err)
		}
	}
}

func TestApply_IgnoresDefaultPrivilegesOfTheCollector(t *testing.T) {
	t.Parallel()

	dbURL := dbtest.New(t)
	schematest.GroupRoles(t)
	collector := pgx.Identifier{schematest.CollectorRole}.Sanitize()
	dbtest.Exec(t, dbURL,
		"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO "+collector,
		"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON FUNCTIONS TO "+collector,
	)
	if err := apply(t, dbURL, load(t)); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if held := sorted(rolePrivileges(t, dbURL, schematest.CollectorRole, collectorFunctions...)); !slices.Equal(held, collectorTablePrivileges) {
		t.Errorf("nyktus_collector holds %v, want %v beyond EXECUTE on its four functions", held, collectorTablePrivileges)
	}
}

func sorted(s []string) []string {
	slices.Sort(s)
	return s
}
