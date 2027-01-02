// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"sync"
	"testing"
)

// TestPinRelayWhileShareRuns: the app (and tests' cleanups) call PinRelay
// while a share's goroutines read the relay trust (QAD's TLS, the mailbox
// client); under -race this fails if the trust is not swapped atomically.
func TestPinRelayWhileShareRuns(t *testing.T) {
	t.Parallel()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 200 {
			_ = tenv(t).pinRelay("")
		}
	}()
	go func() {
		defer wg.Done()
		for range 200 {
			_ = relayClient(tctx(t), "relay.example")
		}
	}()
	wg.Wait()
}
