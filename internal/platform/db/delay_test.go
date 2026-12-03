// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package db

import (
	"testing"
	"time"
)

func TestDelay_ZeroTimeIsTheTimeOfWriting(t *testing.T) {
	if d := Delay(time.Time{}); d != nil {
		t.Errorf("Delay(zero) = %v, want nil", *d)
	}
}

func TestDelay_MeasuresSinceReceipt(t *testing.T) {
	d := Delay(time.Now().Add(-time.Minute))
	if d == nil || *d < time.Minute || *d > time.Minute+time.Second {
		t.Errorf("Delay(a minute ago) = %v, want about a minute", d)
	}
}
