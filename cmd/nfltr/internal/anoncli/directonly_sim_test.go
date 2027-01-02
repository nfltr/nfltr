// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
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

// directLab is a share of size bytes over the cap that a test gives the
// relay, between two sides whose lines carry rate bytes a second.
type directLab struct {
	*sharelab.Lab
	ctx, send, recv context.Context
	envs            [2]*env
	src, dir        string
	want            []byte
}

const directCap = 1 << 20

func newDirectLab(t *testing.T, p sharelab.Path, size int, rate int64) *directLab {
	t.Helper()
	likeNow()
	nf1Viper()
	d := &directLab{Lab: sharelab.SplitCharged(t, simNF1Host, 1, p, 0, [2]int64{rate, rate}), dir: t.TempDir(), want: make([]byte, size)}
	d.Reach()
	for side := range d.envs {
		d.envs[side] = Lab{HTTP: d.HTTPOf[side], List: d.List, NF1: d.NF1, Sender: d.Sender, Receiver: d.Receiver}.env()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Hour)
	t.Cleanup(cancel)
	d.ctx = ctx
	d.send = WithMaxShare(withEnv(ctx, d.envs[sharelab.Sender]), directCap)
	d.recv = withEnv(ctx, d.envs[sharelab.Receiver])
	_, _ = rand.NewChaCha8([32]byte{3}).Read(d.want)
	d.src = filepath.Join(t.TempDir(), "file.bin")
	must(t, os.WriteFile(d.src, d.want, 0o600))
	return d
}

// start opens the share, runs it and claims it: the offer waits.
func (d *directLab) start(t *testing.T, ctx context.Context) (*Incoming, chan error) {
	t.Helper()
	o, err := Share(ctx, d.Home, []string{d.src})
	must(t, err)
	done := make(chan error, 1)
	go func() { _, err := o.Run(ctx, nil, nil); done <- err }()
	tg, err := ParseTarget(d.Own, o.Code)
	must(t, err)
	in, err := Claim(d.recv, tg)
	must(t, err)
	return in, done
}

func (d *directLab) arrived(t *testing.T, rerr, serr error) {
	t.Helper()
	if rerr != nil || serr != nil {
		t.Fatalf("accept %v, run %v; %s", rerr, serr, d.Stats())
	}
	if got, err := os.ReadFile(filepath.Join(d.dir, "file.bin")); err != nil || !bytes.Equal(got, d.want) {
		t.Fatalf("the received file is not the sent one (%d bytes, want %d): %v", len(got), len(d.want), err)
	}
}

// noPasses counts the passes taken.
type noPasses struct{ n int }

func (s *noPasses) Take(context.Context, string) (*HeldPass, error) {
	s.n++
	return nil, errors.New("none")
}
func (s *noPasses) Retake(string) *HeldPass { return nil }
func (s *noPasses) Return(*HeldPass) error  { return nil }
func (s *noPasses) Drop(*HeldPass)          {}

// TestOverTheCapGoesDirect: a share over what the relay carries opens, says
// so in its offer before anyone accepts, arrives directly on one relay and
// across two, spends no pass, and the relay carries none of its file.
func TestOverTheCapGoesDirect(t *testing.T) {
	t.Parallel()
	for _, p := range []sharelab.Path{sharelab.Direct, sharelab.Chained} {
		t.Run(string(p), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				d := newDirectLab(t, p, 8<<20, 1<<20)
				var s noPasses
				in, done := d.start(t, WithPasses(d.send, &s))
				if in.Offer.Direct != directCap || !strings.Contains(in.Offer.Notes(), "goes only over a direct connection") {
					t.Errorf("the offer does not say it goes only directly: %+v, %q", in.Offer, in.Offer.Notes())
				}
				_, rerr := in.Accept(d.recv, d.dir, nil)
				d.arrived(t, rerr, <-done)
				if got := d.GotRelayed(); got > 512<<10 {
					t.Errorf("the relays sent the receiver %d bytes of a share they do not carry", got)
				}
				if s.n != 0 {
					t.Errorf("%d passes taken, want none", s.n)
				}
			})
		})
	}
}

// TestOverTheCapNoDirectPath: no direct path forms: within a minute both
// sides read why and what to do, nothing was sent, nothing is left.
func TestOverTheCapNoDirectPath(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := newDirectLab(t, sharelab.Direct, 8<<20, 1<<20)
		d.CutDirect()
		in, done := d.start(t, d.send)
		at := time.Now()
		_, rerr := in.Accept(d.recv, d.dir, nil)
		serr := <-done
		took := time.Since(at)
		var r, s ErrDirectOnly
		if !errors.As(rerr, &r) || r.Lost || !errors.As(serr, &s) || s.Lost {
			t.Errorf("accept %v, run %v, want ErrDirectOnly", rerr, serr)
		}
		if took > 70*time.Second {
			t.Errorf("it ended after %v", took)
		}
		if got := d.GotRelayed(); got > 512<<10 {
			t.Errorf("%d bytes relayed in vain", got)
		}
		if left := listed(t, d.dir); len(left) != 0 {
			t.Errorf("left there: %q", left)
		}
		for who, said := range map[string]string{"receiver": recvErr(d.recv, rerr, true).Error(), "sender": s.Error() + s.Next(0)} {
			for _, w := range []string{"direct connection", "same Wi-Fi", "in parts of at most 1.0 MB"} {
				if !strings.Contains(said, w) {
					t.Errorf("the %s reads %q, without %q", who, said, w)
				}
			}
		}
	})
}

// TestOverTheCapLosesItsPath: the direct path goes midway. Back within
// receiveOutage, the share goes on and arrives; not back, it ends on both
// sides with what came kept, and the relay carried none of it. A sender whose person
// has Plus and no pass left reads that, and that what came is kept.
func TestOverTheCapLosesItsPath(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		away time.Duration // 0: for good
		plus bool          // and no pass left
	}{{"back", 90 * time.Second, false}, {"gone", 0, false}, {"gone, no pass left", 0, true}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				d := newDirectLab(t, sharelab.Direct, 16<<20, 512<<10)
				send := d.send
				if c.plus {
					d.envs[sharelab.Sender].freeShare = directCap
					send = WithPasses(WithMaxShare(send, 64<<20), &noPasses{})
				}
				in, done := d.start(t, send)
				var mu sync.Mutex
				var said []string
				in.OnPath = func(_ bool, why string) { mu.Lock(); said = append(said, why); mu.Unlock() }
				half, over := make(chan struct{}), make(chan struct{})
				var once sync.Once
				var cut time.Time
				go func() { // never from xfer's callback
					defer close(over)
					select {
					case <-half:
					case <-d.ctx.Done():
						return
					}
					cut = time.Now()
					d.CutDirect()
					if c.away > 0 && sleepOr(d.ctx, c.away) {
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
				mu.Lock()
				defer mu.Unlock()
				if count(said, ReasonDirectLost) == 0 {
					t.Errorf("nobody was told that the path is lost: %q", said)
				}
				if got := d.GotRelayed(); got > 1<<20 {
					t.Errorf("%d bytes relayed", got)
				}
				if c.away > 0 {
					d.arrived(t, rerr, serr)
					return
				}
				var r, s ErrDirectOnly
				var kept ErrKept
				if !errors.As(rerr, &r) || !r.Lost || !errors.As(rerr, &kept) || kept.Bytes < int64(len(d.want))/4 || !errors.As(serr, &s) || !s.Lost {
					t.Errorf("accept %v, run %v, want ErrDirectOnly, lost, with what came kept (the app's %s and %s)", rerr, serr, "kept_direct_lost", "err_direct_lost_send")
				}
				if (s.NoPass != nil) != c.plus {
					t.Errorf("no pass: %v, plus %t (the app's %s)", s.NoPass, c.plus, "err_plus_refused+send_kept")
				}
				if took := time.Since(cut); took < receiveOutage || took > receiveOutage+2*time.Minute {
					t.Errorf("given up after %v, want about %v", took, receiveOutage)
				}
			})
		})
	}
}

// slowDisk makes each write of the receiver's take 20 seconds, one after
// the other.
func (d *directLab) slowDisk() {
	var last time.Time
	var mu sync.Mutex
	d.envs[sharelab.Receiver].writeHook = func(string, int) error {
		mu.Lock()
		next := last.Add(20 * time.Second)
		last = time.Now()
		if next.After(last) {
			last = next
		}
		at := last
		mu.Unlock()
		sleepIn(time.Until(at))
		return nil
	}
}

// TestDirectOutlivesTheRelaysHour: a direct transfer of more than an hour,
// for which the relay carries nothing, is not ended as a share that stands
// still: it arrives. The receiver's disk is what is slow: on a line of a few
// KB a second the path itself comes and goes, and the test would be of that.
func TestDirectOutlivesTheRelaysHour(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := newDirectLab(t, sharelab.Direct, 64<<20, 512<<10)
		d.slowDisk()
		in, done := d.start(t, d.send)
		at := time.Now()
		_, rerr := in.Accept(d.recv, d.dir, nil)
		serr := <-done
		t.Logf("%v, %d bytes from the relays", time.Since(at), d.GotRelayed())
		d.arrived(t, rerr, serr)
		if took := time.Since(at); took < anonshare.Claimed+10*time.Minute {
			t.Fatalf("it took %v: it does not test the hour", took)
		}
	})
}

// TestOverTheCapHidden: with an address hidden only the relay could carry
// the share. At the sender it is refused before a code, as ever; at the
// receiver before anyone is asked, and the sender reads it.
func TestOverTheCapHidden(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := newDirectLab(t, sharelab.Direct, 2<<20, 1<<20)
		var big ErrTooBig
		if _, err := Share(WithRelayOnly(d.send, true), d.Home, []string{d.src}); !errors.As(err, &big) || big.Max != directCap {
			t.Errorf("a hidden sender: %v, want ErrTooBig", err)
		}
		o, err := Share(d.send, d.Home, []string{d.src})
		must(t, err)
		done := make(chan error, 1)
		go func() { _, err := o.Run(d.send, nil, nil); done <- err }()
		tg, err := ParseTarget(d.Own, o.Code)
		must(t, err)
		tg.RelayOnly = true
		var no ErrDirectOnly
		if _, err := Claim(d.recv, tg); !errors.As(err, &no) || !no.Hidden || !strings.Contains(recvErr(d.recv, err, false).Error(), "without --relay-only") {
			t.Errorf("a hidden receiver: %v", err)
		}
		if err := <-done; !errors.As(err, &no) {
			t.Errorf("its sender: %v, want ErrDirectOnly", err)
		}
	})
}

// TestOverTheCapDiskFull: the receiver's room is checked before a byte of
// the file is written, and both read that it is the disk.
func TestOverTheCapDiskFull(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := newDirectLab(t, sharelab.Direct, 8<<20, 1<<20)
		d.envs[sharelab.Receiver].freeBytes = func(string) int64 { return 3 << 20 }
		in, done := d.start(t, d.send)
		_, rerr := in.Accept(d.recv, d.dir, nil)
		var full ErrNoSpace
		var ref ErrRefused
		if serr := <-done; !errors.As(rerr, &full) || !errors.As(serr, &ref) || !ref.NoSpace() {
			t.Errorf("accept %v, run %v, want no space on both", rerr, serr)
		}
		if left := listed(t, d.dir); len(left) != 0 {
			t.Errorf("left there: %q", left)
		}
	})
}

// TestOverTheCapOnAPage: a browser page's first session is relayed, so it
// cannot take a share that goes only directly: both read so within a
// minute, and nothing is left there. (Its own path would carry it, were it
// once open.)
func TestOverTheCapOnAPage(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newPageShare(t, 1<<20, 0)
		src := filepath.Join(t.TempDir(), "file.bin")
		must(t, os.WriteFile(src, make([]byte, 2<<20), 0o600))
		l.ctx = WithMaxShare(l.ctx, directCap)
		s := l.send(t, src)
		in := l.claim(t, s.o.Code)
		dir, at := t.TempDir(), time.Now()
		_, rerr := in.Accept(l.ctx, dir, nil)
		serr := <-s.done
		var no ErrDirectOnly
		if !errors.As(rerr, &no) || !errors.As(serr, &no) || time.Since(at) > 70*time.Second {
			t.Errorf("accept %v, run %v after %v; want ErrDirectOnly on both", rerr, serr, time.Since(at))
		}
		if left := listed(t, dir); len(left) != 0 {
			t.Errorf("left there: %q", left)
		}
	})
}
