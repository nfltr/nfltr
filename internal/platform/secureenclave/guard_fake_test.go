// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build nfltr_fakeenclave

package secureenclave

import "testing"

// The fake build is what a test env asks for: it never refuses it.
func TestFakeEnclaveServesATestEnv(t *testing.T) {
	t.Setenv(FakeEnv, "1")
	if err := RefuseRealInTest(); err != nil {
		t.Fatal(err)
	}
}
