// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"testing"
	"time"
)

// A person whose last machine removed itself left, on that entry's date. One
// whose machine is left did not, nor one whom an admin took out, and a machine
// of theirs that is added again ends it.
func TestLeftAt(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	const ana = "ana@example.com"
	left := func() time.Time { return f.log.State().LeftAt[ana] }
	f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "ana-2", Person: ana, Groups: []string{}})
	f.must(kNew, OpMachineRemove, MachineRemove{Key: kid(t, kNew)})
	if !left().IsZero() {
		t.Error("a person with a machine left is said to have left")
	}
	f.must(kAna, OpMachineRemove, MachineRemove{Key: kid(t, kAna)})
	if left().Format(time.RFC3339) != at {
		t.Errorf("left at %v, want %s", left(), at)
	}
	f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kNewA), Machine: "ana-3", Person: ana, Groups: []string{}})
	if !left().IsZero() {
		t.Error("a person who is back is said to have left")
	}
	f.must(kRoot, OpMachineRemove, MachineRemove{Key: kid(t, kNewA)})
	if !left().IsZero() {
		t.Error("a person whom the root took out is said to have left")
	}
}
