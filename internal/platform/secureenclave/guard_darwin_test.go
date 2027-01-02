// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build darwin && !nfltr_fakeenclave

package secureenclave

import (
	"errors"
	"strings"
	"testing"
)

// A process that asks for the test binary's fake Enclave
// (NFLTR_TEST_FAKE_ENCLAVE) but runs a binary built without it never
// reaches this Mac's real Enclave: every entry refuses before loading
// Security.framework, naming the build that has the fake.
func TestRealEnclaveRefusesATestEnv(t *testing.T) {
	t.Setenv(FakeEnv, "1")
	if err := RefuseRealInTest(); !errors.Is(err, ErrRealInTest) {
		t.Fatalf("RefuseRealInTest() = %v; want ErrRealInTest", err)
	}
	_, _, createErr := create(false)
	_, pubErr := publicKey([]byte("ref"))
	_, approveErr := approve("test")
	for name, err := range map[string]error{"available": available(), "create": createErr, "publicKey": pubErr, "approve": approveErr} {
		if !errors.Is(err, ErrRealInTest) {
			t.Errorf("%s with %s set: %v; want ErrRealInTest", name, FakeEnv, err)
		}
	}
	if msg := ErrRealInTest.Error(); !strings.Contains(msg, "nfltr_fakeenclave") || !strings.Contains(msg, "go build -mod=vendor -tags \"$(cat scripts/nfltr-test-tags)\"") {
		t.Fatalf("the refusal names no fix: %s", msg)
	}
	t.Setenv(FakeEnv, "")
	if err := RefuseRealInTest(); err != nil {
		t.Fatalf("without %s: %v", FakeEnv, err)
	}
}
