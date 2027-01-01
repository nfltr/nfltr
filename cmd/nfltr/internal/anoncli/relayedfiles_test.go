// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"testing"

	"github.com/nfltr/nfltr/send/xfer"
)

// A file counts by what of it went by the relay, once the receiver has all of
// it: not one that is under way, nor what it had before.
func TestRelayedFiles(t *testing.T) {
	t.Parallel()
	f := newRelayedFiles([]xfer.Entry{{Size: 10}, {Size: 10}, {Size: 10}})
	want := func(when string, n int64) {
		t.Helper()
		if got := f.arrived(); got != n {
			t.Errorf("%s: %d bytes arrived by the relay, want %d", when, got, n)
		}
	}
	f.holds(100)
	f.wrote(0, 10, true)
	want("sent", 0)
	f.holds(109)
	want("all but one byte is there", 0)
	f.holds(110)
	want("there", 10)
	f.wrote(1, 4, true)
	f.wrote(1, 6, false)
	f.holds(120)
	want("the end went directly", 14)
	f.wrote(2, 9, true)
	f.holds(129)
	want("a part of the last", 14)
}
