// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package session_test

import (
	"net/http"
	"testing"
	"time"
)

// Through the whole console: every role reads the techniques of ATT&CK, a key
// reads them only with catalog:read, and a request without credentials
// receives 401. The permission is checked before the list is read, like every
// route.
func TestAttackTechniques_FollowRolesAndKeyScopes(t *testing.T) {
	t.Parallel()

	d := newTestDB(t)
	createUser(t, d, "ada@example.com", "admin", "active", testPassword)
	createUser(t, d, "vic@example.com", "viewer", "active", testPassword)
	srv := startConsole(t, d)
	admin := mustSignIn(t, srv)
	viewer := signIn(t, srv, "vic@example.com", testPassword, nil)
	if viewer.status != http.StatusOK || viewer.cookie == nil {
		t.Fatalf("sign in as viewer: %d %v", viewer.status, viewer.body)
	}
	keyWith := func(scopes ...string) map[string]string {
		body := mustJSON(t, map[string]any{
			"name": scopes[0], "scopes": scopes, "password": testPassword,
			"expires_at": time.Now().Add(24 * time.Hour).Format(time.RFC3339),
		})
		r := send(t, srv, http.MethodPost, "/api/v1/api-keys", body, admin, nil)
		key, _ := r.body["key"].(string)
		if r.status != http.StatusCreated || key == "" {
			t.Fatalf("create key with %v: %d %v", scopes, r.status, r.body)
		}
		return bearer(key)
	}
	catalog, events := keyWith("catalog:read"), keyWith("events:read")

	const path = "/api/v1/attack/techniques"
	for _, tt := range []struct {
		name   string
		cookie *http.Cookie
		header map[string]string
		status int
	}{
		{"admin", admin, nil, http.StatusOK},
		{"viewer", viewer.cookie, nil, http.StatusOK},
		{"key with catalog:read", nil, catalog, http.StatusOK},
		{"key without catalog:read", nil, events, http.StatusForbidden},
		{"no credentials", nil, nil, http.StatusUnauthorized},
	} {
		r := send(t, srv, http.MethodGet, path, "", tt.cookie, tt.header)
		if r.status != tt.status {
			t.Errorf("%s: GET %s = %d %v, want %d", tt.name, path, r.status, r.body, tt.status)
		}
		if r.status == http.StatusOK {
			if list, _ := r.body["techniques"].([]any); len(list) == 0 {
				t.Errorf("%s: no techniques in %v", tt.name, r.body)
			}
		}
	}
	if n := d.count(t, `SELECT count(*) FROM audit_entries WHERE action = 'catalog.read' AND outcome = 'denied' AND actor_kind = 'api_key'`); n == 0 {
		t.Error("the denied read is not recorded in the audit log")
	}
}
