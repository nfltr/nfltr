// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"testing"
	"time"
)

// A checkpoint is ahead of a clock when it is dated more than
// MaxCheckpointAhead after it, and not at that allowance or before
// (mutant cp-never-ahead).
func TestCheckpointAheadOfAClock(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	c, err := ParseCheckpoint(cpLine(t, kRoot, NewCheckpoint(f.log, nil, Numbers{}, t0)))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		now  time.Time
		want bool
	}{
		{t0, false},
		{t0.Add(time.Hour), false},
		{t0.Add(-MaxCheckpointAhead), false},
		{t0.Add(-MaxCheckpointAhead - time.Second), true},
		{t0.Add(-10 * 365 * 24 * time.Hour), true},
	} {
		if got := c.Ahead(tc.now); got != tc.want {
			t.Errorf("a checkpoint of %s at %s: ahead %v, want %v", c.At, tc.now.Format(time.RFC3339), got, tc.want)
		}
	}
}
