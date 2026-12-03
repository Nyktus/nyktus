// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package dns

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// ErrInvalidQuery means that a query does not have the form of one that the
// handler of the DNS role builds.
var ErrInvalidQuery = errors.New("invalid query")

// Validate returns an error that wraps ErrInvalidQuery unless q has the form of
// a query that the handler builds: a trigger value, a zone of the form that the
// configuration accepts, labels in front of the value as prefixOf writes them,
// a type as qtypeName writes it and a transport of "udp" or "tcp". A query that
// is recorded later, such as one that an edge buffered, passes through someone
// who could have changed it, so it is checked rather than cleaned again. The
// error names the field, never its content, which is untrusted.
func (q Query) Validate() error {
	switch {
	case !isTriggerValue(q.Value):
		return invalidQuery("value")
	case !isZone(q.Zone):
		return invalidQuery("zone")
	case !isPrefix(q.Prefix):
		return invalidQuery("prefix")
	case !isQType(q.QType):
		return invalidQuery("type")
	case q.Transport != "udp" && q.Transport != "tcp":
		return invalidQuery("transport")
	}
	return nil
}

func invalidQuery(field string) error {
	return fmt.Errorf("%w: %s", ErrInvalidQuery, field)
}

// maxZoneLength is the longest zone, as the configuration accepts it.
const maxZoneLength = 200

// isZone reports whether s has the form of a zone as the configuration accepts
// it: in lower case without a trailing dot, at least two labels of 1 to 63
// letters, digits and hyphens without a hyphen at either end, and a last label
// that is not a number. The configuration has the same rule; this package does
// not import it, because it reads settings of every role and the inventory's
// rules for redirect targets, which the DNS role must not depend on.
func isZone(s string) bool {
	labels := strings.Split(s, ".")
	if len(s) > maxZoneLength || len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			if c := label[i]; (c < 'a' || c > 'z') && !isDigit(c) && c != '-' {
				return false
			}
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// isPrefix reports whether s has the form that prefixOf returns: empty, or
// labels of lowercase letters, digits, '-', '_' and '?' joined by dots, within
// maxPrefixLength.
func isPrefix(s string) bool {
	if s == "" {
		return true
	}
	if len(s) > maxPrefixLength {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" {
			return false
		}
		for i := range len(label) {
			if c := label[i]; (c < 'a' || c > 'z') && !isDigit(c) && c != '-' && c != '_' && c != '?' {
				return false
			}
		}
	}
	return true
}

// isQType reports whether s is the name that qtypeName gives a type: its name,
// or "TYPE" and its number for a type without a name in upper case. Every other
// spelling of a type, such as "TYPE1" for "A", is refused.
func isQType(s string) bool {
	t, ok := dns.StringToType[s]
	if !ok {
		// Every string that is not "TYPE" and a number in its shortest form fails
		// the comparison below: one without the prefix, such as "1", and one that
		// does not parse, for which ParseUint returns 0 or the largest number,
		// whose names differ from it.
		n, _ := strconv.ParseUint(strings.TrimPrefix(s, "TYPE"), 10, 16)
		t = uint16(n)
	}
	return qtypeName(t) == s
}
