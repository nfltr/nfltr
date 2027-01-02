// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
)

// TestPhoneAllowedLateGoesDirectAtOnce: nothing passes between two phones on
// one Wi-Fi (the local network permission not given yet), and the first round
// fails; 3 s later the permission is given at one of them, whose app says so
// (NetworkChanged): the share goes direct within a second, whichever of the
// two it was, not at the end of the backoff 17 s later.
func TestPhoneAllowedLateGoesDirectAtOnce(t *testing.T) {
	t.Parallel()
	for _, end := range []string{"receiver", "sender"} {
		t.Run(end, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				sender := &agent.DeviceNet{}
				sender.SetAddrs([]netip.Addr{phoneSender})
				l := phoneLab(t, sender, &phonePC{})
				router := simNet(t).Router.(*anonrelaytest.LossRouter)
				router.SetLoss(1)
				dev := tenv(t).dev
				dev.SetAddrs([]netip.Addr{phoneReceiver})
				var slog, rlog pathLog
				var once sync.Once
				var mu sync.Mutex
				var allowed, went time.Time
				rlog.seen = func(direct bool, _ string) {
					if direct {
						mu.Lock()
						if went.IsZero() {
							went = time.Now()
						}
						mu.Unlock()
						return
					}
					once.Do(func() {
						time.AfterFunc(3*time.Second, func() {
							router.SetLoss(0)
							mu.Lock()
							allowed = time.Now()
							mu.Unlock()
							if end == "sender" {
								sender.Changed()
							} else {
								dev.Changed()
							}
						})
					})
				}
				phoneShare(t, l, 40<<20, &slog, &rlog, nil) // 1 MiB/s relayed
				mu.Lock()
				defer mu.Unlock()
				if took := went.Sub(allowed); allowed.IsZero() || went.IsZero() || took > time.Second {
					t.Fatalf("direct %v after the permission (receiver's paths %v), want 1 s at most", took, rlog.list())
				} else {
					t.Logf("share, %s's change: direct %.2f s after it", end, took.Seconds())
				}
			})
		})
	}
}
