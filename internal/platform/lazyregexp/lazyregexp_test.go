// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package lazyregexp

import "testing"

func TestNewCompilesInTestBinaries(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("New accepted an invalid pattern in a test binary; it must compile at once there")
		}
	}()
	New(`(`)
}

func TestRegexpForwards(t *testing.T) {
	r := New(`a(\d+)`)
	if !r.MatchString("xa12") || r.FindStringSubmatch("a7")[1] != "7" ||
		r.ReplaceAllString("a1 a2", "b") != "b b" {
		t.Fatal("lazy Regexp does not behave as regexp.Regexp")
	}
}
