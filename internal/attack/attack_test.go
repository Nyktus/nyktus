// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package attack

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

var techniqueID = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)

// The embedded list is generated, but the code relies on its form: one entry
// per identifier, in order, every sub-technique named after its parent, and a
// name and tactics for each.
func TestEmbeddedList_IsConsistent(t *testing.T) {
	t.Parallel()

	var l list
	if err := json.Unmarshal(data, &l); err != nil {
		t.Fatalf("parse embedded list: %v", err)
	}
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+$`).MatchString(l.Version) || l.Version != Version() {
		t.Errorf("version = %q, want a version such as 20.0", l.Version)
	}
	// The list is a selection; tools/attackgen checks that it is the whole one.
	if len(l.Techniques) == 0 || len(techniques) != len(l.Techniques) {
		t.Errorf("%d techniques, %d distinct; want some, all distinct", len(l.Techniques), len(techniques))
	}
	for i, tech := range l.Techniques {
		if !techniqueID.MatchString(tech.ID) {
			t.Errorf("identifier %q is malformed", tech.ID)
		}
		if i > 0 && l.Techniques[i-1].ID >= tech.ID {
			t.Errorf("%s follows %s; want ascending identifiers", tech.ID, l.Techniques[i-1].ID)
		}
		if strings.TrimSpace(tech.Name) != tech.Name || tech.Name == "" || len(tech.Tactics) == 0 {
			t.Errorf("%s: name %q, tactics %v; want both", tech.ID, tech.Name, tech.Tactics)
		}
		// A sub-technique is named after its parent, which the selection
		// need not hold: "Parent: Sub".
		if _, _, sub := strings.Cut(tech.ID, "."); sub {
			if parent, ok := techniques[strings.Split(tech.ID, ".")[0]]; (ok && !strings.HasPrefix(tech.Name, parent.Name+": ")) || !strings.Contains(tech.Name, ": ") {
				t.Errorf("%s %q: want the name of a sub-technique after that of its parent", tech.ID, tech.Name)
			}
		}
	}
}

func TestLookup(t *testing.T) {
	t.Parallel()

	got, ok := Lookup("T1003.006")
	if !ok || got.Name != "OS Credential Dumping: DCSync" || len(got.Tactics) != 1 || got.Tactics[0] != "Credential Access" {
		t.Errorf("Lookup(T1003.006) = %+v, %v", got, ok)
	}
	if _, ok := Lookup("T1003"); !ok {
		t.Error("Lookup(T1003) found no technique")
	}
	// Revoked (T1086, now T1059.001) and deprecated (T1064) techniques are not
	// offered, nor are techniques of ATT&CK outside the selection (T1003.001),
	// malformed or unknown identifiers.
	for _, id := range []string{"T1086", "T1064", "T1003.001", "T1530", "T9999", "T1003.999", "t1003", "T1003.1", "", " T1003"} {
		if _, ok := Lookup(id); ok {
			t.Errorf("Lookup(%q) found a technique", id)
		}
	}

	got.Tactics[0] = "changed"
	if again, _ := Lookup("T1003.006"); again.Tactics[0] != "Credential Access" {
		t.Error("changing a returned technique changed the list")
	}
}
