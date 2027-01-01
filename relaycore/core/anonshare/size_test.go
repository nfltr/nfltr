// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import "testing"

// A size over a limit never reads as the limit; any other reads as Size has it.
func TestOver(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		n, limit int64
		want     string
	}{
		{5_050_000_000, 5e9, "5.1 GB"},
		{5_000_000_001, 5e9, "5.1 GB"},
		{5_120_000_000, 5e9, "5.1 GB"},
		{5e9, 5e9, "5 GB"},
		{4_990_000_000, 5e9, "5.0 GB"},
		{4_970_000_000, 4_960_000_000, "5.1 GB"},
		{50_000_000_001, 50e9, "50.1 GB"},
		{250_000_000_001, 250e9, "251 GB"},
		{100_010_000_000, 100e9, "101 GB"},
		{1_000_001, 1e6, "1.1 MB"},
		{501, 500, "501 bytes"},
	} {
		if got := Size(Over(c.n, c.limit)); got != c.want {
			t.Errorf("%d beside %d reads %s, want %s", c.n, c.limit, got, c.want)
		}
	}
	for _, limit := range []int64{999, 1e3, 999_960, 1e6, 99_960_000_000, 5e9, 50e9, 100e9, 250e9} {
		for d := int64(1); d <= limit; d *= 3 {
			if said := Size(Over(limit+d, limit)); said == Size(limit) || Over(limit+d, limit) < limit+d {
				t.Errorf("%d beside %d reads %s", limit+d, limit, said)
			}
		}
	}
}
