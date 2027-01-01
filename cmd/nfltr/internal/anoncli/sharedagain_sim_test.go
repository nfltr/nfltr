// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
)

// TestCutShareSharedAgain: a share of 4 MiB at 1 MiB/s that a cut ended a
// quarter in, shared again into the same directory, starts at the bytes the
// first try kept and lands whole, with no stage left: whichever side was
// away and for however long, the relay restarted, the sender's copy of the
// file given another time, or a try in between that failed before its first
// byte, which says that what came before it is kept.
func TestCutShareSharedAgain(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		cut  func(r *againRun)
		then func(r *againRun) // between the cut's end and the next share
	}{
		{name: "receiver away 60s", cut: func(r *againRun) { r.recv.sleep(time.Minute) }},
		{name: "receiver away 10m", cut: func(r *againRun) { r.recv.sleep(10 * time.Minute) }},
		{name: "sender away 60s", cut: func(r *againRun) { r.send.sleep(time.Minute) }},
		{name: "sender away 10m", cut: func(r *againRun) { r.send.sleep(10 * time.Minute) }},
		{name: "relay restarted", cut: func(r *againRun) {
			r.relay.Restart()
			r.send.sleep(2 * time.Second)
			r.recv.sleep(2 * time.Second)
		}},
		{name: "another time", cut: func(r *againRun) { r.send.sleep(time.Minute) }, then: func(r *againRun) {
			later := time.Now().Add(time.Hour)
			must(r.t, os.Chtimes(r.src, later, later))
		}},
		{name: "a try that failed early", cut: func(r *againRun) { r.recv.sleep(time.Minute) }, then: func(r *againRun) {
			r.renv.acceptHook = func() { r.send.sleep(10 * time.Minute) }
			_, err := r.share(nil)
			r.renv.acceptHook = nil
			var kept ErrKept
			if !errors.As(err, &kept) {
				r.t.Errorf("a try that failed before its first byte: %v; want it to say that what came before is kept", err)
			}
			pass(10 * time.Minute)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := newAgainRun(t)
				_, err := r.share(c.cut)
				var kept ErrKept
				if !errors.As(err, &kept) || kept.Bytes < againSize/4 || kept.Bytes >= againSize {
					t.Fatalf("the cut share: %v (%d bytes kept), want at least a quarter kept", err, kept.Bytes)
				}
				pass(10 * time.Minute)
				if c.then != nil {
					c.then(r)
				}
				first, err := r.share(nil)
				if err != nil {
					t.Fatalf("shared again: %v", err)
				}
				if first != kept.Bytes {
					t.Errorf("shared again it started at %d bytes, want the %d kept", first, kept.Bytes)
				}
				if got, err := os.ReadFile(filepath.Join(r.dir, "one.bin")); err != nil || !bytes.Equal(got, r.want) {
					t.Errorf("the file is not the sender's (%d bytes, %v)", len(got), err)
				}
				if es, _ := os.ReadDir(r.dir); len(es) != 1 {
					t.Errorf("the directory holds %v, want the file alone", es)
				}
				pass(31 * time.Second) // the cut sessions' ends linger (pathswitch's Detach, 30 s)
			})
		})
	}
}

const againSize = 4 << 20

// againRun is a sender and a receiver, each in an env of its own behind
// its own network (sleepSide), and the file and directory they share.
type againRun struct {
	t          *testing.T
	relay      interface{ Restart() }
	send, recv *sleepSide
	sctx, rctx context.Context
	renv       *env
	src, dir   string
	want       []byte
}

func newAgainRun(t *testing.T) *againRun {
	l := newNF1Lab(t)
	n := simNet(t)
	r := &againRun{t: t, relay: l.relay, send: newSleepSide(t, 1<<20), recv: newSleepSide(t, 1<<20), renv: newEnv(),
		src: filepath.Join(t.TempDir(), "one.bin"), dir: t.TempDir(), want: make([]byte, againSize)}
	nr := relaycoretest.NewSim(t, n, "10.0.0.2")
	cfg := func(s *sleepSide) func(string) nfnet.Config {
		return func(string) nfnet.Config {
			return nfnet.Config{Relay: simNF1Host, AgentRelay: nr.GRPC, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
				return s.dial(ctx, "tcp", nr.Proxy)
			}}
		}
	}
	te := tenv(t)
	te.trust.Store(r.send.trust())
	te.nf1Relay = cfg(r.send)
	te.nf1Agent = func(ctx context.Context) context.Context { return agenttest.WithDialRelay(ctx, r.send.dial) }
	off := nfnet.DirectOff
	r.renv.trust.Store(r.recv.trust())
	r.renv.carrierDial = anonshare.DialUpgrade
	r.renv.useList(simList(l.relay, 1))
	r.renv.nf1Relay, r.renv.nf1Direct = cfg(r.recv), &off
	var cancel context.CancelFunc
	r.sctx, cancel = context.WithTimeout(l.ctx, 3*time.Hour)
	t.Cleanup(cancel)
	r.rctx, cancel = context.WithTimeout(withEnv(context.Background(), r.renv), 3*time.Hour)
	t.Cleanup(cancel)
	_, _ = rand.Read(r.want)
	must(t, os.WriteFile(r.src, r.want, 0o644))
	return r
}

// share shares the file to its end on both sides, cut (nil: nothing) once a
// quarter arrived: the receiver's first count and how its Accept ended.
func (r *againRun) share(cut func(*againRun)) (first int64, err error) {
	o, err := Share(r.sctx, "", []string{r.src})
	if err != nil {
		r.t.Fatal(err)
	}
	sent := make(chan struct{})
	go func() { defer close(sent); _, _ = o.Run(r.sctx, nil, nil) }()
	tg, err := ParseTarget("", o.Code)
	if err != nil {
		r.t.Fatal(err)
	}
	in, err := Claim(r.rctx, tg)
	if err != nil {
		r.t.Fatal(err)
	}
	var once sync.Once
	quarter, done := make(chan struct{}), make(chan struct{})
	go func() { // never from xfer's callback: Cut waits for the carriers' pumps
		defer close(done)
		if <-quarter; cut != nil {
			cut(r)
		}
	}()
	first = -1
	_, err = in.Accept(r.rctx, r.dir, func(got int64) {
		if first < 0 {
			first = got
		}
		if got >= againSize/4 {
			once.Do(func() { close(quarter) })
		}
	})
	once.Do(func() { close(quarter) })
	<-done
	<-sent
	return first, err
}

// pass lets d of the bubble's clock go by.
func pass(d time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	<-ctx.Done()
}
