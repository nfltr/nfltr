// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli/sharelab"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// overFreeLimit puts the share's relay over its month's bytes for free
// shares: carried is what it counted since, all of it signalling.
func (d *directLab) overFreeLimit(t *testing.T) (carried func() int64) {
	t.Helper()
	const used = 1 << 40
	file := filepath.Join(t.TempDir(), "month")
	must(t, os.WriteFile(file, []byte(time.Now().UTC().Format("2006-01")+" 1099511627776\n"), 0o600))
	m, err := anonshare.OpenMonth(file, 0, used, time.Now())
	must(t, err)
	d.HomeRV.Month = m
	d.send = WithMaxShare(d.send, MaxShare) // no size keeps it off the relay
	return func() int64 { return m.Used(time.Now()) - used }
}

// TestPausedShareGoesDirectForHours: while the relay's month is over its
// limit for free shares, a small share and one that takes over an hour both
// arrive directly. Both sides read before Accept that relaying is paused
// until the 1st, and the relay carries only their signalling.
func TestPausedShareGoesDirectForHours(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		path sharelab.Path
		size int
		rate int64
		over time.Duration
	}{
		{"small", sharelab.Direct, 300 << 10, 1 << 20, 0},
		{"two relays", sharelab.Chained, 8 << 20, 1 << 20, 0},
		{"hours", sharelab.Direct, 64 << 20, 512 << 10, anonshare.Claimed + 10*time.Minute}, // on a slow disk
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				d := newDirectLab(t, c.path, c.size, c.rate)
				if c.over > 0 {
					d.slowDisk()
				}
				carried := d.overFreeLimit(t)
				in, done := d.start(t, d.send)
				if n := in.Offer.Notes(); !strings.Contains(n, "paused until the 1st of next month") || !strings.Contains(n, "direct connection") || !strings.Contains(n, "Plus") {
					t.Errorf("before Accept it reads %q", n)
				}
				at := time.Now()
				_, rerr := in.Accept(d.recv, d.dir, nil)
				d.arrived(t, rerr, <-done)
				took := time.Since(at)
				t.Logf("%v, %d bytes carried", took, carried())
				if n := carried(); n > anonshare.SignalBytes/2 {
					t.Errorf("the relay carried %d bytes for it, want its signalling only", n)
				}
				if took < c.over {
					t.Fatalf("it took %v: it does not test the hour", took)
				}
			})
		})
	}
}

// TestPausedShareLosesItsPath: the direct path of such a share goes midway:
// back in time it goes on and arrives; gone for good, it ends with what came
// kept, saying that relaying is paused. The relay carried none of the file.
func TestPausedShareLosesItsPath(t *testing.T) {
	t.Parallel()
	for _, away := range []time.Duration{90 * time.Second, 0} {
		t.Run(away.String(), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				d := newDirectLab(t, sharelab.Direct, 16<<20, 512<<10)
				carried := d.overFreeLimit(t)
				in, done := d.start(t, d.send)
				half, over := make(chan struct{}), make(chan struct{})
				var once sync.Once
				go func() { // never from xfer's callback
					defer close(over)
					select {
					case <-half:
					case <-d.ctx.Done():
						return
					}
					d.CutDirect()
					if away > 0 && sleepOr(d.ctx, away) {
						d.OpenDirect()
					}
				}()
				_, rerr := in.Accept(d.recv, d.dir, func(n int64) {
					if n > int64(len(d.want))/2 {
						once.Do(func() { close(half) })
					}
				})
				serr := <-done
				<-over
				t.Logf("%d bytes carried", carried())
				if n := carried(); n > anonshare.SignalBytes {
					t.Errorf("the relay carried %d bytes for it", n)
				}
				if away > 0 {
					d.arrived(t, rerr, serr)
					return
				}
				var kept ErrKept
				var r, s ErrDirectOnly
				if !errors.As(rerr, &kept) || !errors.As(rerr, &r) || !r.Lost || !errors.Is(rerr, anonshare.ErrPausedMonth) || !errors.As(serr, &s) || !s.Lost || !errors.Is(serr, anonshare.ErrPausedMonth) {
					t.Errorf("accept %v, run %v, want the path lost while relaying is paused, with what came kept (the app's %s and %s)", rerr, serr, "kept_paused", "err_paused_lost_send")
				}
			})
		})
	}
}

// TestPausedShareNoDirectPath: with no direct path, or an address hidden at
// either side, both read that relaying is paused until the 1st, that direct
// goes on and that Plus is the other way; nothing is sent.
func TestPausedShareNoDirectPath(t *testing.T) {
	t.Parallel()
	words := func(t *testing.T, who, said string) {
		t.Helper()
		for _, w := range []string{"paused until the 1st of next month", "direct", "network", "Plus"} {
			if !strings.Contains(said, w) {
				t.Errorf("the %s reads %q, without %q", who, said, w)
			}
		}
	}
	synctest.Test(t, func(t *testing.T) {
		d := newDirectLab(t, sharelab.Direct, 300<<10, 1<<20)
		carried := d.overFreeLimit(t)
		d.CutDirect()
		in, done := d.start(t, d.send)
		at := time.Now()
		_, rerr := in.Accept(d.recv, d.dir, nil)
		serr := <-done
		if took := time.Since(at); took > 70*time.Second {
			t.Errorf("it ended after %v", took)
		}
		var s ErrDirectOnly
		if !errors.As(serr, &s) || s.Lost || !errors.Is(rerr, anonshare.ErrPausedMonth) || !errors.Is(serr, anonshare.ErrPausedMonth) {
			t.Errorf("accept %v, run %v, want ErrPausedMonth", rerr, serr)
		}
		words(t, "receiver", recvErr(d.recv, rerr, true).Error())
		words(t, "sender", s.Error()+s.Next(0))
		if n := carried(); n > anonshare.SignalBytes || len(listed(t, d.dir)) != 0 {
			t.Errorf("%d bytes carried, left there: %q", n, listed(t, d.dir))
		}

		if _, err := Share(WithRelayOnly(d.send, true), d.Home, []string{d.src}); !errors.Is(err, anonshare.ErrPausedMonth) {
			t.Errorf("a hidden sender: %v, want ErrPausedMonth", err)
		}
		o, err := Share(d.send, d.Home, []string{d.src})
		must(t, err)
		go func() { _, err := o.Run(d.send, nil, nil); done <- err }()
		tg, err := ParseTarget(d.Own, o.Code)
		must(t, err)
		tg.RelayOnly = true
		if _, err := Claim(d.recv, tg); !errors.Is(err, anonshare.ErrPausedMonth) {
			t.Errorf("a hidden receiver: %v, want ErrPausedMonth", err)
		}
		if err := <-done; !errors.Is(err, anonshare.ErrPausedMonth) {
			t.Errorf("its sender: %v, want ErrPausedMonth", err)
		}
	})
}
