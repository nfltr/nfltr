// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// The tests a starved machine runs as a gate (every CPU but two busy,
// the tests at nice 19): an attempt can prove nothing either way (no
// spare QUIC session came up, QUIC won the race, a setup step outran
// setupBound) and is then run again on a fresh share, at most
// starvedTries times; every run must end conclusive, so the last
// inconclusive attempt fails the test (never a skip). Each is logged as
// "inconclusive attempt", the gate's count. A lost, duplicated or
// reordered frame fails the test inside its attempt, never retried.
const starvedTries = 5

// setupBound bounds a starved test's setup: open, claim, the first
// carriers and the handshake (seconds on an idle machine).
const setupBound = 90 * time.Second

// conclusive runs attempt until one proves something (nil); an attempt
// whose error is errProvesNothing is run again, at most starvedTries
// times; any other error fails t at once.
func conclusive(t testing.TB, attempt func() error) {
	t.Helper()
	for try := 1; ; try++ {
		err := attempt()
		if err == nil {
			return
		}
		if !errors.Is(err, errProvesNothing) {
			t.Fatal(err)
		}
		t.Logf("inconclusive attempt %d of %d: %v", try, starvedTries, err)
		if try == starvedTries {
			t.Fatalf("no conclusive attempt in %d: the run proves nothing (a starved gate needs every run conclusive)", starvedTries)
		}
	}
}

// setupErr is a setup step's error: inconclusive when ctx (the step's
// setupBound) ended it, else the error as it is (a refusal, a bug).
func setupErr(ctx context.Context, err error) error {
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("%w: the setup outran %v (%v)", errProvesNothing, setupBound, err)
	}
	return err
}

// TestConclusive: conclusive runs an inconclusive attempt again, at most
// starvedTries times, then fails (never a skip); any other error (a lost
// frame) fails at once, never run again; a conclusive attempt passes
// (mutants starved-skips, starved-retries-loss).
func TestConclusive(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		errs    []error // the attempts' results in turn (the last repeats)
		runs    int
		failed  bool
		skipped bool
	}{
		{"conclusive after two inconclusive", []error{errProvesNothing, errProvesNothing, nil}, 3, false, false},
		{"never conclusive fails", []error{errProvesNothing}, starvedTries, true, false},
		{"a lost frame is not run again", []error{errors.New("frame 7 lost or out of order")}, 1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ft := &fakeTB{TB: t}
			runs := 0
			done := make(chan struct{})
			go func() {
				defer close(done)
				conclusive(ft, func() error {
					e := tc.errs[min(runs, len(tc.errs)-1)]
					runs++
					return e
				})
			}()
			<-done
			if runs != tc.runs || ft.failed != tc.failed || ft.skipped != tc.skipped {
				t.Fatalf("%d attempts, failed %v, skipped %v; want %d, %v, %v", runs, ft.failed, ft.skipped, tc.runs, tc.failed, tc.skipped)
			}
		})
	}
}

// fakeTB records conclusive's verdict: Fatal and Skip end its goroutine.
type fakeTB struct {
	testing.TB
	failed, skipped bool
}

func (f *fakeTB) Helper()               {}
func (f *fakeTB) Logf(string, ...any)   {}
func (f *fakeTB) Fatal(...any)          { f.failed = true; runtime.Goexit() }
func (f *fakeTB) Fatalf(string, ...any) { f.failed = true; runtime.Goexit() }
func (f *fakeTB) Skipf(string, ...any)  { f.skipped = true; runtime.Goexit() }

// starvation measures how long this process went unscheduled until stop:
// the longest gap between a 10 ms sleeper's wakes past its 10 ms. A
// silence bound that this outruns may cut a carrier rightly.
func starvation() (stop func() time.Duration) {
	//realclock: measures the OS scheduler's stalls of this process, which no bubble's clock sees
	var worst atomic.Int64
	done := make(chan struct{})
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		for last := time.Now(); ; {
			select {
			case <-done:
				return
			case <-time.After(10 * time.Millisecond):
			}
			now := time.Now()
			if g := int64(now.Sub(last) - 10*time.Millisecond); g > worst.Load() {
				worst.Store(g)
			}
			last = now
		}
	}()
	return func() time.Duration {
		close(done)
		<-ended
		return time.Duration(worst.Load())
	}
}

// TestSlowFrameIsNotSilence: a frame whose bytes arrive slower than the
// carrier's silence bound (a starved party or relay: a 64 KiB REC took
// 620 ms on a QUIC carrier under background priority, with 200 ms pings)
// is progress, not a silent relay: the carrier stays. Red before (mutant
// silence-by-frame): the silence timer ran from the last whole frame,
// killed the carrier inside one, and what was in it was lost (a counted
// break; raw frames short). The receiver's carrier is the one under test
// (only it trickles). A cut of it in an attempt whose process went
// unscheduled for half the bound or more proves nothing (make ci's
// carrier-load at nice 19: the bound is 150 ms
// here): conclusive runs it again on a fresh pair; a cut without such a
// stall, or a frame lost or out of order, fails at once. The sender's
// carrier reads nothing but the relay's pings, and its silence adds the
// wakes along their way (the relay's ping timer, its write, the client's
// read): under test-under-load its longest gap reached 131 ms in an
// attempt whose worst stall was 38 ms (bac81da: the sender's
// carrier reopened at 39.7 ms, the receiver's never). Its reopen alone,
// every frame intact, proves nothing of the receiver's carrier: run again.
func TestSlowFrameIsNotSilence(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rv, cl, _ := carrierRelay(t, DefaultLimits)
		tn := &tune{ping: 50 * time.Millisecond} // silence: 150 ms
		rv.tune, cl.tune = tn, tn
		cl.Dial = func(ctx context.Context, c *Client, k Kind, tok string) (io.ReadWriteCloser, bool, error) {
			rwc, broke, err := DialUpgrade(ctx, c, k, tok)
			if err != nil {
				return nil, broke, err
			}
			return rwc, false, nil
		}
		rcl := &Client{HTTP: cl.HTTP, Base: cl.Base, Dial: func(ctx context.Context, c *Client, k Kind, tok string) (io.ReadWriteCloser, bool, error) {
			rwc, broke, err := cl.Dial(ctx, c, k, tok)
			if err != nil {
				return nil, broke, err
			}
			return trickle{rwc}, false, nil
		}, tune: tn}
		conclusive(t, func() error {
			stalled := starvation()
			o, err := cl.Open(context.Background(), KindPair, 0)
			if err != nil {
				t.Fatal(err)
			}
			snd := o.Mailbox.(*HTTPMailbox)
			defer snd.Close()
			rcv, err := rcl.ClaimSID(context.Background(), o.SID)
			if err != nil {
				t.Fatal(err)
			}
			defer rcv.Close()
			confirm(t, snd, rcv)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			const n = 3
			go func() {
				for i := range n {
					_ = snd.Send(ctx, Frame{FrameWord, bytes.Repeat([]byte{byte(i)}, MaxFrame)})
				}
			}()
			for i := range n {
				var f Frame
				if f, err = rcv.Recv(ctx); err != nil {
					break
				}
				if f.Kind != FrameWord || len(f.Body) != MaxFrame || f.Body[0] != byte(i) {
					t.Fatalf("frame %d: %s %d bytes, first %d: lost or out of order", i, f.Kind, len(f.Body), f.Body[0])
				}
			}
			gs, _ := snd.Reconnects()
			gr, _ := rcv.Reconnects()
			worst := stalled()
			if err == nil && gs+gr == 0 {
				return nil
			}
			if err == nil && gr == 0 {
				return fmt.Errorf("%w: only the sender's carrier, which reads only pings, reopened (%d; every frame intact; the process unscheduled at most %v)", errProvesNothing, gs, worst)
			}
			if worst >= tn.carrierSilence()/2 {
				return fmt.Errorf("%w: a carrier was cut (%v; reconnects: sender %d, receiver %d) while the process went unscheduled %v, past half the %v bound", errProvesNothing, err, gs, gr, worst, tn.carrierSilence())
			}
			if err != nil {
				t.Fatalf("%v (the process unscheduled at most %v of the %v bound)", err, worst, tn.carrierSilence())
			}
			t.Fatalf("a carrier was reopened while its frames arrived (killed as silent): reconnects sender %d, receiver %d (the process unscheduled at most %v)", gs, gr, worst)
			return nil
		})
	})
}

// trickle reads at most 4 KiB every 20 ms: a 64 KiB frame takes over
// 300 ms (the receiver's carrier, TestSlowFrameIsNotSilence).
type trickle struct{ io.ReadWriteCloser }

func (r trickle) Read(p []byte) (int, error) {
	sleepIn(20 * time.Millisecond)
	return r.ReadWriteCloser.Read(p[:min(len(p), 4<<10)])
}
