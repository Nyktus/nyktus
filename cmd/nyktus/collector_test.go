// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nyktus.org/nyktus/internal/edge"
	"nyktus.org/nyktus/internal/platform/schematest"
)

// A collector started with its own login passes the checks of production, trusts
// the certificates of its CA file, records what an edge holds and stops when its
// context ends.
func TestRun_ServesTheCollector(t *testing.T) {
	t.Parallel()

	ownerURL, collectorURL := schematest.Collector(t)
	owner := schematest.Open(t, ownerURL)
	if _, err := owner.Exec(t.Context(), `
INSERT INTO honeytokens (type, name, severity, trigger_value) VALUES ('web_url', 'h', 'medium', repeat('a', 26))`); err != nil {
		t.Fatal(err)
	}
	secret, _ := edge.NewSecret()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		items := `[{"seq":1,"age_ms":0,"request":{"values":["aaaaaaaaaaaaaaaaaaaaaaaaaa"],"method":"GET",` +
			`"client_ip":"","user_agent":"","referer":"","accept_language":"","body":""}}]`
		if r.URL.Query().Get("after") != "" {
			items = "[]"
		}
		_, _ = w.Write([]byte(`{"epoch":"6f1c2a9e-3b7d-4e15-9a60-1d8f5c4b2e07","acked":0,"items":` + items + `}`))
	}))
	defer srv.Close()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, ca, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	env := map[string]string{
		"NYKTUS_COLLECTOR_DATABASE_URL": collectorURL,
		"NYKTUS_COLLECTOR_EDGES":        "dmz=" + srv.URL,
		"NYKTUS_COLLECTOR_EDGE_SECRET":  secret,
		"NYKTUS_COLLECTOR_CA_FILE":      caFile,
	}
	var stderr bytes.Buffer
	exited := make(chan int, 1)
	src := source(env)
	src.ReadFile = os.ReadFile
	go func() {
		exited <- run(ctx, []string{"serve", "--roles=collector"}, src, &bytes.Buffer{}, &stderr)
	}()

	for {
		var events int
		if err := owner.QueryRow(ctx, "SELECT count(*) FROM events").Scan(&events); err != nil {
			t.Fatalf("count events: %v", err)
		}
		if events == 1 {
			break
		}
		select {
		case code := <-exited:
			t.Fatalf("collector exited with %d before it recorded; stderr: %s", code, stderr.String())
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	if code := <-exited; code != exitOK {
		t.Errorf("exit code = %d, want %d; stderr: %s", code, exitOK, stderr.String())
	}
	for _, want := range []string{`"msg":"collector: started","edges":["dmz"]`, `"msg":"collector: stopped"`} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("log does not contain %s: %s", want, stderr.String())
		}
	}
	if strings.Contains(stderr.String(), secret) {
		t.Errorf("the secret reached the log: %s", stderr.String())
	}
}

// Outside development, the collector refuses a login that is not its own, such
// as the one of the trigger, before it fetches anything.
func TestRun_CollectorRefusesTheLoginOfTheTrigger(t *testing.T) {
	t.Parallel()

	_, triggerURL := schematest.Trigger(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	secret, _ := edge.NewSecret()
	env := map[string]string{
		"NYKTUS_COLLECTOR_DATABASE_URL": triggerURL,
		"NYKTUS_COLLECTOR_EDGES":        "dmz=https://127.0.0.1:1",
		"NYKTUS_COLLECTOR_EDGE_SECRET":  secret,
	}
	var stderr bytes.Buffer
	if code := run(ctx, []string{"serve", "--roles=collector"}, source(env), &bytes.Buffer{}, &stderr); code != exitFailure {
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, exitFailure, stderr.String())
	}
	if !strings.Contains(stderr.String(), "nyktus_collector") || strings.Contains(stderr.String(), "collector: started") {
		t.Errorf("stderr = %q, want it to name the role of the collector", stderr.String())
	}
}
