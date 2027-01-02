// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1anon

import (
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/spf13/viper"
)

// TestShareLimitsFromSettings: the nf1.anon.share_* keys set the share
// mailbox's budget class; unset keys keep anonshare.DefaultLimits.
func TestShareLimitsFromSettings(t *testing.T) {
	t.Parallel()
	v := viper.New()
	// box 0: no limit known, the flags as they are
	if got := fromSettings(v, 0).Share; got != anonshare.DefaultLimits {
		t.Fatalf("unset: %+v, want the defaults %+v", got, anonshare.DefaultLimits)
	}
	v.Set("nf1.anon.share_bytes", int64(1_000_000_000))
	v.Set("nf1.anon.share_day_bytes", int64(2_000_000_000))
	v.Set("nf1.anon.share_per_hour", 7)
	v.Set("nf1.anon.share_failed_claims_per_hour", 9)
	v.Set("nf1.anon.share_sessions", 600)
	v.Set("nf1.anon.share_stalled", 36)
	v.Set("nf1.anon.app_sessions", 50)
	v.Set("nf1.anon.app_day_bytes", int64(3_000_000_000))
	want := anonshare.DefaultLimits
	want.Cap, want.DayBytes, want.PerHour, want.FailedClaims, want.Sessions, want.Stalled = 1_000_000_000, 2_000_000_000, 7, 9, 600, 36
	want.AppSessions, want.AppDayBytes = 50, 3_000_000_000
	v.Set("nf1.anon.app_life", time.Duration(0))
	want.AppLife = 0 // no limit, not the default
	if got := New(fromSettings(v, 0), nil).Share(); got != want {
		t.Fatalf("set: %+v, want %+v", got, want)
	}
}

// TestShareLimitsWithinBox: with the flags the share relay's install
// sets (640 shares, 36 stalled) and a box of 300 MiB (the 1 GiB host's:
// GOMEMLIMIT 35 % of RAM, less 15 % and the idle RSS): the shares are held
// inside the box at 1.5 MiB each (200), the stalled cap the install set
// stands (36: the scaling check's gate 7's 37th stalled closes the oldest;
// mutant budget-stalled); unset, the default stalled cap is held inside
// the box (half of it at 8 MiB a stalled share: 18).
func TestShareLimitsWithinBox(t *testing.T) {
	t.Parallel()
	v := viper.New()
	if got := New(fromSettings(v, 300<<20), nil).Share(); got.Stalled != 18 {
		t.Fatalf("300 MiB box, no flags: %d stalled; want the box's 18", got.Stalled)
	}
	v.Set("nf1.anon.share_sessions", 640)
	v.Set("nf1.anon.share_stalled", 36)
	reg := New(fromSettings(v, 300<<20), nil)
	if got := reg.Share(); got.Sessions != 200 || got.Stalled != 36 {
		t.Fatalf("300 MiB box: %d shares, %d stalled; want 200, 36 (the install's stalled cap)", got.Sessions, got.Stalled)
	}
	// The box the caps were held in is the one the QUIC pool is cut from:
	// a box read again later (a grown idle RSS: here the host's own) left
	// the full cap past it.
	if reg.Box() != 300<<20 || reg.Share().QUICPool(reg.Box()) != 0 {
		t.Fatalf("box %d, pool %d: want the 300 MiB the caps were held in, its pool 0 (200 shares at 1.5 MiB fill it)", reg.Box(), reg.Share().QUICPool(reg.Box()))
	}
}
