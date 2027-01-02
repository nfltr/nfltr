// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
)

// sleepSide is one side's computer in a sleep test: every connection it
// opens (its box requests and carrier at the share relay, its nf1 sessions
// or agent link at the nf1 relay) goes through legs, and sleep cuts them
// all and refuses its dials for d.
type sleepSide struct {
	legs  *anonrelaytest.Lossy
	via   func(ctx context.Context, network, addr string) (net.Conn, error)
	until atomic.Int64 // asleep until then (UnixNano)
}

func newSleepSide(t *testing.T, rate int64) *sleepSide {
	s := &sleepSide{legs: anonrelaytest.NewLossy(1, 0, time.Millisecond)}
	s.legs.SetRate(rate)
	t.Cleanup(s.legs.Stop)
	s.via = s.legs.HTTPClient(simNet(t)).Transport.(*http.Transport).DialContext
	return s
}

func (s *sleepSide) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if time.Now().UnixNano() < s.until.Load() {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ENETUNREACH}
	}
	return s.via(ctx, network, addr)
}

// trust is the side's relay client: simNet's, its dials the side's.
func (s *sleepSide) trust() *relayTrust {
	return &relayTrust{http: &http.Client{Transport: &http.Transport{DialContext: s.dial, DialTLSContext: s.dial, DisableKeepAlives: true}}}
}

func (s *sleepSide) sleep(d time.Duration) {
	s.until.Store(time.Now().Add(d).UnixNano())
	s.legs.Cut()
}

// sleepEnd is how one side's share ended.
type sleepEnd struct {
	err   error
	after time.Duration // after the sleep began
}

// sleepRun is one share of a 4 MiB file at 1 MiB/s, relayed, in which one
// side's computer sleeps for d once a quarter arrived (silent: nothing is
// cut or refused, the side's connections hold their bytes for d): each side in an env
// of its own (the sender's is t's, the receiver's a second one with the
// same relays), so one side's connections are cut and refused, the other's
// untouched. It returns how each side ended and whether the received file
// equals the source. Both sides' contexts end after an hour of the
// bubble's clock: a side that never ends shows as its deadline.
func sleepRun(t *testing.T, sender, silent bool, d time.Duration) (recv, send sleepEnd, same bool) {
	l := newNF1Lab(t)
	n := simNet(t)
	te := tenv(t)
	sd, rd := newSleepSide(t, 1<<20), newSleepSide(t, 1<<20)
	nr := relaycoretest.NewSim(t, n, "10.0.0.2") // the lab's nf1 relay again, each side's dials its own
	off := nfnet.DirectOff
	cfg := func(dial func(ctx context.Context, network, addr string) (net.Conn, error)) func(string) nfnet.Config {
		return func(string) nfnet.Config {
			return nfnet.Config{Relay: simNF1Host, AgentRelay: nr.GRPC, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
				return dial(ctx, "tcp", nr.Proxy)
			}}
		}
	}
	// the sender: t's env
	te.trust.Store(sd.trust())
	te.nf1Relay = cfg(sd.dial)
	te.nf1Agent = func(ctx context.Context) context.Context { return agenttest.WithDialRelay(ctx, sd.dial) }
	// the receiver: an env of its own
	re := newEnv()
	re.trust.Store(rd.trust())
	re.carrierDial = anonshare.DialUpgrade
	re.useList(simList(l.relay, 1))
	re.nf1Relay, re.nf1Direct = cfg(rd.dial), &off

	sctx, scancel := context.WithTimeout(l.ctx, time.Hour)
	defer scancel()
	rctx, rcancel := context.WithTimeout(withEnv(context.Background(), re), time.Hour)
	defer rcancel()

	const size = 4 << 20
	want := make([]byte, size)
	_, _ = rand.Read(want)
	src := filepath.Join(t.TempDir(), "one.bin")
	must(t, os.WriteFile(src, want, 0o644))
	o, err := Share(sctx, "", []string{src})
	if err != nil {
		t.Fatal(err)
	}
	var began atomic.Int64 // the sleep's start (UnixNano)
	since := func() time.Duration { return time.Duration(time.Now().UnixNano() - began.Load()) }
	sent := make(chan sleepEnd, 1)
	go func() {
		_, err := o.Run(sctx, nil, nil)
		sent <- sleepEnd{err, since()}
	}()
	tg, err := ParseTarget("", o.Code)
	if err != nil {
		t.Fatal(err)
	}
	in, err := Claim(rctx, tg)
	if err != nil {
		t.Fatal(err)
	}

	var once sync.Once
	some, cut := make(chan struct{}), make(chan struct{})
	go func() { // never from xfer's callback: Cut waits for the carriers' pumps
		defer close(cut)
		select {
		case <-some:
			began.Store(time.Now().UnixNano())
			side := rd
			if sender {
				side = sd
			}
			if silent {
				side.legs.Blackout(d)
			} else {
				side.sleep(d)
			}
		case <-rctx.Done():
		}
	}()
	dir := t.TempDir()
	_, err = in.Accept(rctx, dir, func(got int64) {
		if got >= size/4 && got < size {
			once.Do(func() { close(some) })
		}
	})
	select {
	case <-some:
	default:
		t.Fatal("the transfer ended before the sleep")
	}
	<-cut
	recv = sleepEnd{err, since()}
	send = <-sent
	got, _ := os.ReadFile(filepath.Join(dir, "one.bin"))
	same = bytes.Equal(got, want)
	// the cut sessions' ends linger (pathswitch's Detach, 30 s)
	wait, done := context.WithTimeout(context.Background(), 31*time.Second)
	defer done()
	<-wait.Done()
	return recv, send, same
}

// TestShareAcrossASleep: what a share does today when one side's computer
// sleeps (or loses its network) mid-transfer and wakes after d, 60 s or
// 300 s: no cell completes. The side awake hears from the share relay that
// the other left (anonshare.PeerLeftAfter, 20 s after the sleeper's box
// connection ended) and stops; the sleeper gives up about 64 s after it
// fell asleep with "the relay went away", awake again (60 s) or not
// (300 s). Both sides end with an error, the receiver keeping what came.
//
// A 5 s outage of either side (Wi-Fi off and on) is shorter than
// PeerLeftAfter: the share resumes and completes about 13 s after the
// outage began. A receiver that goes silent for 60 s with nothing closed
// (silent: its connections pass no byte either way, Lossy's Blackout)
// completes too, 8 s after it is back: the relay saw no connection end, so
// it told the sender nothing.
func TestShareAcrossASleep(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		sender bool
		silent bool
		d      time.Duration
	}{
		{"receiver 5s", false, false, 5 * time.Second},
		{"sender 5s", true, false, 5 * time.Second},
		{"receiver silent 60s", false, true, 60 * time.Second},
		{"receiver 60s", false, false, 60 * time.Second},
		{"receiver 300s", false, false, 300 * time.Second},
		{"sender 60s", true, false, 60 * time.Second},
		{"sender 300s", true, false, 300 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				recv, send, same := sleepRun(t, c.sender, c.silent, c.d)
				t.Logf("receiver ended %v after the sleep began: %T %v", recv.after, recv.err, recv.err)
				t.Logf("sender ended %v after the sleep began: %T %v", send.after, send.err, send.err)
				if c.silent || c.d < time.Minute { // it completes, within 15 s of the outage's end
					if recv.err != nil || send.err != nil || !same {
						t.Errorf("receiver: %v, sender: %v, the received file equals the source: %v; want the share complete", recv.err, send.err, same)
					}
					if last := max(recv.after, send.after); last < c.d || last > c.d+15*time.Second {
						t.Errorf("the share ended %v after the outage began; want within 15 s of its end at %v", last, c.d)
					}
					return
				}
				if same {
					t.Error("the file arrived whole")
				}
				awake, asleep, left := send, recv, ErrReceiverGone
				if c.sender {
					awake, asleep, left = recv, send, ErrSenderGone
				}
				if !errors.Is(awake.err, left) || awake.after < anonshare.PeerLeftAfter || awake.after > anonshare.PeerLeftAfter+time.Second {
					t.Errorf("the side awake ended %v after the sleep began: %v; want %v within a second of %v", awake.after, awake.err, left, anonshare.PeerLeftAfter)
				}
				if !errors.Is(asleep.err, ErrRelayGone) || asleep.after < time.Minute || asleep.after > 70*time.Second {
					t.Errorf("the sleeper ended %v after the sleep began: %v; want %v between 60 s and 70 s", asleep.after, asleep.err, ErrRelayGone)
				}
				var kept ErrKept
				if !errors.As(recv.err, &kept) || kept.Bytes < 1<<20 {
					t.Errorf("the receiver's end keeps %d bytes: %v; want at least the quarter received", kept.Bytes, recv.err)
				}
			})
		})
	}
}
