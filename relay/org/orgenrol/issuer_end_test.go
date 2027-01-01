// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// In the issuer certificate's last minute every certificate it signs ends
// with it and is at or past its half life as issued (NotBefore is a
// minute before the issue), so a renewal succeeds and is due again at
// once: the keeper waits RetryWait before it asks again, instead of asking as fast
// as the issuer signs (each renewal a line of the issuer's log, from every
// machine of the organisation; mutant renew-spins-at-the-issuers-end).
func TestKeeperDoesNotSpinAtTheIssuersEnd(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const left = 50 * time.Second
		f := newFleetWith(t, func(f *fleet) {
			f.noWatch = true
			f.org = newOrg(t, f.clk.Now().Add(left-orgpki.IssuerLife))
		})
		var asked atomic.Int32
		before := serial(f.m)
		f.relay.mu.Lock()
		f.relay.fail = func(box string) error {
			// when due, and once more retryWait later; a request past those is
			// refused, which ends a loop: it would hold the bubble's clock
			if box == orgpki.EnrolMailbox(f.org.id) && asked.Add(1) > 2 {
				return errors.New("asked in a loop")
			}
			return nil
		}
		f.relay.mu.Unlock()
		k := f.keeper()
		k.RetryWait, k.FollowEvery, k.WakeEvery, k.RenewOnly = 0, 0, time.Second, true // the package's waits
		keep(t, f.ctx, k)
		for range int(left/time.Second) - 1 { // the fleet's clock runs with the bubble's
			time.Sleep(time.Second)
			f.clk.Add(time.Second)
		}
		if n := asked.Load(); n > 2 {
			t.Fatalf("%d requests in the issuer certificate's last %s: the keeper asks in a loop", n, left)
		}
		if serial(f.m) == before {
			t.Fatal("not renewed: the certificate was never due, so this test checks nothing")
		}
	})
}
