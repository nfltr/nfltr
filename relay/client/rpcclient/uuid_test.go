// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package rpcclient

import (
	"regexp"
	"testing"
)

func TestNewUUIDIsRandomVersion4(t *testing.T) {
	t.Parallel()
	v4 := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	a, b := newUUID(), newUUID()
	for _, id := range []string{a, b} {
		if !v4.MatchString(id) {
			t.Fatalf("newUUID() = %q, want a version 4, variant 10 UUID", id)
		}
	}
	if a == b {
		t.Fatalf("two calls returned the same id %q", a)
	}
}
