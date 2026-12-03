// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package db

import "time"

// Delay returns how long ago something received at t arrived, measured with the
// monotonic clock of the process when t carries one, or nil for the zero time.
// The functions that record events take it instead of a time, so that the time of
// an event does not depend on the clocks of two hosts agreeing, and record nil as
// the time of writing.
func Delay(t time.Time) *time.Duration {
	if t.IsZero() {
		return nil
	}
	d := time.Since(t)
	return &d
}
