// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package trigger

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
)

// ErrInvalidRequest means that a request does not have the form of one that the
// handler of the trigger builds.
var ErrInvalidRequest = errors.New("invalid request")

// Validate returns an error that wraps ErrInvalidRequest unless r has the form
// of a request that the handler builds: one to eight different strings of the
// form of a trigger value, a method that is recorded, headers that are cleaned
// and within their lengths, and a cleaned body within its length for a POST
// only. A request that is recorded later, such as one that an edge buffered,
// passes through someone who could have changed it, so it is checked rather
// than cleaned again: cleaning would turn what the trigger never sends into
// something that looks like what it sends. The error names the field, never its
// content, which is untrusted.
func (r Request) Validate() error {
	if len(r.Values) == 0 || len(r.Values) > maxCandidates {
		return invalidRequest("number of values")
	}
	for i, v := range r.Values {
		if !isTriggerValue(v) {
			return invalidRequest("value")
		}
		if slices.Contains(r.Values[:i], v) {
			return invalidRequest("repeated value")
		}
	}
	if !recordedMethod(r.Method) {
		return invalidRequest("method")
	}
	switch {
	case !isUntrusted(r.UserAgent, maxUserAgentBytes):
		return invalidRequest("user agent")
	case !isUntrusted(r.Referer, maxRefererBytes):
		return invalidRequest("referer")
	case !isUntrusted(r.AcceptLanguage, maxAcceptLanguageBytes):
		return invalidRequest("accept language")
	case r.Body != "" && r.Method != http.MethodPost:
		return invalidRequest("body of a method other than POST")
	case !isUntrusted(r.Body, maxBodyExcerptBytes):
		return invalidRequest("body")
	}
	return nil
}

func invalidRequest(field string) error {
	return fmt.Errorf("%w: %s", ErrInvalidRequest, field)
}

// isUntrusted reports whether s is what untrusted returns for it: valid UTF-8 of
// printable characters within maxBytes. Line breaks and tabs, which the handler
// turns into spaces in a body, are not printable either.
func isUntrusted(s string, maxBytes int) bool {
	return untrusted(s, maxBytes) == s
}
