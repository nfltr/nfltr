// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"errors"
	"strings"
	"testing"
)

// A line longer than MaxEntrySize is refused before it is decoded, though
// the root signed it and every field of it is in order; the same entry
// under the cap is read. Nothing of the long line is kept (mutant
// entry-any-size).
func TestEntryLongerThanTheCapIsRefused(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	h, n := f.log.Head()
	add := func(name string) []byte {
		return f.on(h, n, kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: name, Person: "ana@example.com", Groups: []string{"ops"}})
	}
	long := add(strings.Repeat("a", MaxEntrySize) + "-1")
	if _, err := Parse(long); !errors.Is(err, ErrEntry) || !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("Parse of a %d-byte line: %v, want it refused for its size", len(long), err)
	}
	before := len(f.log.Lines())
	if err := f.log.Hold(long); !errors.Is(err, ErrEntry) {
		t.Fatalf("Hold of a %d-byte line: %v", len(long), err)
	}
	if err := f.log.Merge(long); !errors.Is(err, ErrEntry) {
		t.Fatalf("Merge of a %d-byte line: %v", len(long), err)
	}
	if got := len(f.log.Lines()); got != before {
		t.Fatalf("the log holds %d lines after the long one, want %d", got, before)
	}
	fits := add(strings.Repeat("a", 200) + "-1")
	if _, err := Parse(fits); err != nil {
		t.Fatalf("Parse of a %d-byte line: %v", len(fits), err)
	}
}
