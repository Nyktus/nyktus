// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package trigger

import (
	"bytes"
	"io/fs"
	"os"
	"testing"
)

// The reference proxy answers a request for an image that it limits itself with
// this file, so a difference in a single byte would tell the limit from the
// trigger.
func TestPixel_IsTheFileOfTheReferenceProxy(t *testing.T) {
	t.Parallel()

	got, err := fs.ReadFile(os.DirFS("../../deploy/compose/nginx"), "pixel.gif")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pixel) {
		t.Errorf("pixel.gif = %x, want the pixel of the trigger, %x", got, pixel)
	}
}
