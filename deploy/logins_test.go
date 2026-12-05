// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package deploy

import (
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var groupRole = regexp.MustCompile(`CREATE ROLE (nyktus_[a-z]+) NOLOGIN`)

// groupRoles returns the group roles of the server roles.
func groupRoles(t *testing.T) []string {
	t.Helper()
	matches := groupRole.FindAllSubmatch(readFile(t, "postgres/roles.sql"), -1)
	if len(matches) < 5 {
		t.Fatalf("roles.sql creates %d group roles, want at least those of the five server roles", len(matches))
	}
	roles := make([]string, len(matches))
	for i, match := range matches {
		roles[i] = string(match[1])
	}
	return roles
}

// A server role without a login in an installation cannot start there.
func TestEveryGroupRole_HasALoginInEveryInstallation(t *testing.T) {
	t.Parallel()

	installations := map[string][]string{
		"dev":     {"dev/initdb/10-nyktus.sql"},
		"compose": {"compose/initdb/10-nyktus.sh", "compose/collector-login.sh"},
	}
	for name, files := range installations {
		var scripts strings.Builder
		for _, file := range files {
			scripts.Write(readFile(t, file))
		}
		for _, role := range groupRoles(t) {
			login := regexp.MustCompile(`CREATE ROLE ` + role + `_login LOGIN [^;]*IN ROLE ` + role + `;`)
			if !login.MatchString(scripts.String()) {
				t.Errorf("the installation %q creates no login of %s", name, role)
			}
		}
	}
}

// The script that sets up a database creates a login for every group role when
// it is asked for all of them, writes its URL into a file of its own that only
// the owner reads, and prints no password. psql is replaced by a script that
// records what it receives.
func TestSetupScript_CreatesALoginForEveryGroupRole(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	received := filepath.Join(dir, "sql")
	stub := `#!/bin/sh
case "$*" in
*--file*) ;;
*--command*) echo f ;;
*) cat >>"$SQL_OUT" ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "psql"), []byte(stub), 0o700); err != nil { //nolint:gosec // G306: the script must be executable, and it lies in a temporary directory.
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "postgres/setup.sh", "--client-host", "db.example.net", "--dns", "--collector", "--out", out) //nolint:gosec // G204: the arguments are constants and temporary directories of the test.
	cmd.Env = append(cmd.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "SQL_OUT="+received)                    //nolint:forbidigo // The script finds openssl on the PATH of the test.
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("setup.sh: %v\n%s", err, output)
	}

	sql, err := fs.ReadFile(os.DirFS(dir), "sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range groupRoles(t) {
		role := strings.TrimPrefix(group, "nyktus_")
		file := filepath.Join(out, role+".db.env")
		info, err := os.Stat(file)
		if err != nil {
			t.Errorf("no file for %s: %v", group, err)
			continue
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Errorf("%s has the mode %o, want 600", file, mode)
		}
		data, err := fs.ReadFile(os.DirFS(out), role+".db.env")
		if err != nil {
			t.Fatal(err)
		}
		url := regexp.MustCompile(`^NYKTUS_` + strings.ToUpper(role) + `_DATABASE_URL=postgres://` + group + `_login:([0-9a-f]{48})@db\.example\.net/nyktus\?sslmode=verify-full\n$`)
		match := url.FindSubmatch(data)
		if match == nil {
			t.Errorf("%s has not the form of a connection URL of %s_login", file, group)
			continue
		}
		password := string(match[1])
		if want := "CREATE ROLE " + group + "_login LOGIN PASSWORD '" + password + "' IN ROLE " + group + ";"; !strings.Contains(string(sql), want) {
			t.Errorf("the SQL does not create %s_login with the password of its file", group)
		}
		if strings.Contains(string(output), password) {
			t.Errorf("setup.sh printed the password of %s_login", group)
		}
	}
}
