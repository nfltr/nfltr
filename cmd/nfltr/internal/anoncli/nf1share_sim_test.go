// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/send/xfer"
	"github.com/spf13/viper"
)

// simNF1Host is the sim nf1 relay's name, as the minted addresses name it.
const simNF1Host = "nf1.sim"

var nf1Settings sync.Once

// nf1Lab is a share on t's simulated network (simNet): the share relay
// r1.sim, the one relay of t's list, whose box binds addresses of the nf1
// relay simNF1Host, and that nf1 relay (relaycoretest), which carries the
// share's sessions relayed (no direct path in the bubble). ctx is the
// sender's: its nf1 agent dials the relay on the same network.
type nf1Lab struct {
	ctx   context.Context
	relay *anonrelaytest.Relay
	// claiming runs as a claim starts (nil: nothing)
	claiming func()
}

func newNF1Lab(t *testing.T) *nf1Lab {
	t.Helper()
	f := simRelay(t, "r1.sim", anonshare.Limits{Cap: 1 << 30, DayBytes: 1 << 30, PerHour: 100, Channels: 9, Sources: 9, Sessions: 9, Queued: 1 << 30}, nil)
	return &nf1Lab{ctx: tctx(t), relay: f}
}

// simNF1 is t's sim nf1 relay (simNF1Host on simNet, made at its first
// use), which f's box binds addresses of: every share of t's env runs its
// transfer there, relayed (no direct path in the bubble).
func simNF1(t *testing.T, f *anonrelaytest.Relay) {
	nf1Viper()
	f.RV.NF1Hosts = []string{simNF1Host}
	te := tenv(t)
	if te.nf1Relay != nil {
		return
	}
	n := simNet(t)
	nr := relaycoretest.NewSim(t, n, "10.0.0.1")
	te.nf1Relay = func(string) nfnet.Config {
		return nfnet.Config{Relay: simNF1Host, AgentRelay: nr.GRPC, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
			return n.Dial(ctx, "tcp", nr.Proxy)
		}}
	}
	off := nfnet.DirectOff
	te.nf1Direct = &off
	te.nf1Agent = func(ctx context.Context) context.Context { return agenttest.WithDialRelay(ctx, n.Dial) }
}

// loopNF1 is simNF1 for a relay on loopback (newFakeRelay): a loopback
// nf1 relay of the same name, where the sender registers its share's
// address before its code exists (Share).
func loopNF1(t *testing.T, f *anonrelaytest.Relay) {
	nf1Viper()
	f.RV.NF1Hosts = []string{simNF1Host}
	te := tenv(t)
	if te.nf1Relay != nil {
		return
	}
	nr := relaycoretest.New(t)
	te.nf1Relay = func(string) nfnet.Config {
		return nfnet.Config{Relay: simNF1Host, AgentRelay: nr.GRPC, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", nr.Proxy)
		}}
	}
	off := nfnet.DirectOff
	te.nf1Direct = &off
}

// nf1Viper is the nf1 relay settings every share test's relay runs with.
func nf1Viper() {
	nf1Settings.Do(func() { // never undone: every test here sets the same
		viper.Set("nf1.enabled", true)
		viper.Set("nf1.hosts", []string{simNF1Host})
		viper.Set("nf1.websocket", true) // the browser's leg (nf1ws_sim_test.go)
		// the relay's default: a WebSocket a page closed mid-transfer is a half
		// close at the relay, whose writes then wait for the page's credit
		// until this bound (pagedial_sim_test.go's moved sessions)
		viper.Set("nf1.websocket_idle", 10*time.Minute)
		viper.Set("nf1.anon.enabled", true)
		viper.Set("nf1.anon.leg_bytes", 1<<40)
		viper.Set("nf1.anon.leg_time", 24*time.Hour)
		viper.Set("nf1.anon.bucket_bytes", 1<<40)
		viper.Set("nf1.anon.bucket_rate", 1e12)
	})
}

// sendRun is a share of tree(t) opened and running (Run) in the
// background; its result arrives on done.
type sendRun struct {
	o    *Outgoing
	done chan error
	res  Result
}

func (l *nf1Lab) send(t *testing.T, src string) *sendRun {
	t.Helper()
	o, err := Share(l.ctx, "", []string{src})
	if err != nil {
		t.Fatal(err)
	}
	r := &sendRun{o: o, done: make(chan error, 1)}
	go func() {
		res, err := o.Run(l.ctx, nil, nil)
		r.res = res
		r.done <- err
	}()
	return r
}

// claim claims the share's code: its offer waits for Accept or Decline.
func (l *nf1Lab) claim(t *testing.T, code string) *Incoming {
	t.Helper()
	tg, err := ParseTarget("", code)
	if err != nil {
		t.Fatal(err)
	}
	if l.claiming != nil {
		l.claiming()
	}
	in, err := Claim(l.ctx, tg)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

// session opens one nf1 session of in's address that names transfer id,
// as Accept's do, and reads its answer (xfer: the manifest, or a refusal).
func (l *nf1Lab) session(t *testing.T, in *Incoming, id []byte) error {
	t.Helper()
	e := envOf(l.ctx)
	d, err := nfnet.NewDialer(e.nf1Config(in.dialer.relay))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close() //nolint:errcheck
	ctx, cancel := context.WithTimeout(l.ctx, 2*time.Minute)
	defer cancel()
	c, err := d.DialTarget(ctx, in.target, nfnet.DialOptions{Direct: nfnet.DirectOff})
	if err != nil {
		return err
	}
	defer c.Close() //nolint:errcheck
	if _, err := c.Write(id); err != nil {
		return err
	}
	_, err = xfer.ReceiveFrom(ctx, &watchedSession{Conn: c, c: c}, xfer.Receiving{Dir: t.TempDir()})
	return err
}

// TestNF1ShareEndToEnd: a share opened with Share and Run, claimed with
// Claim and Accept, moves its files over the sender's nf1 address,
// relayed, and both ends say done.
func TestNF1ShareEndToEnd(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newNF1Lab(t)
		src := tree(t)
		s := l.send(t, src)
		in := l.claim(t, s.o.Code)
		if in.Offer.Files != 2 || in.Offer.Names[0] != "photos" {
			t.Fatalf("offer %+v", in.Offer)
		}
		dir := t.TempDir()
		res, err := in.Accept(l.ctx, dir, nil)
		if err != nil {
			t.Fatalf("accept: %v", err)
		}
		if err := <-s.done; err != nil {
			t.Fatalf("run: %v", err)
		}
		if res != s.res || res.Files != 2 {
			t.Fatalf("received %+v, sent %+v", res, s.res)
		}
		same(t, src, filepath.Join(dir, "photos"))
	})
}

// TestNF1ShareDecline: a declined offer moves nothing; the sender's Run
// ends with ErrDeclined.
func TestNF1ShareDecline(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newNF1Lab(t)
		s := l.send(t, tree(t))
		in := l.claim(t, s.o.Code)
		in.Decline(l.ctx)
		if err := <-s.done; !errors.Is(err, anonshare.ErrDeclined) {
			t.Fatalf("run after a decline: %v, want ErrDeclined", err)
		}
	})
}

// TestNF1ShareOtherTransferRefused: a session of the share's address that
// names another transfer id than the offer's is refused before any file
// byte, and the offered transfer still completes after it.
func TestNF1ShareOtherTransferRefused(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newNF1Lab(t)
		src := tree(t)
		s := l.send(t, src)
		in := l.claim(t, s.o.Code)
		id, err := manifestDigest(in.Offer.Manifest)
		if err != nil {
			t.Fatal(err)
		}
		other := append([]byte(nil), id...)
		other[0] ^= 1
		tenv(t).acceptHook = func() { // the sender serves once accepted
			err := l.session(t, in, other)
			if !errors.Is(err, xfer.ErrRefused) || !strings.Contains(err.Error(), errOtherTransfer.Error()) {
				t.Errorf("a session of another transfer: %v, want the refusal %q", err, errOtherTransfer)
			}
		}
		dir := t.TempDir()
		if _, err := in.Accept(l.ctx, dir, nil); err != nil {
			t.Fatalf("accept after the refused session: %v", err)
		}
		if err := <-s.done; err != nil {
			t.Fatalf("run: %v", err)
		}
		same(t, src, filepath.Join(dir, "photos"))
	})
}

// TestNF1ShareNoSessionAfterVerdict: once the transfer's verdict is in,
// the address serves nothing: a session of the same transfer id fails.
func TestNF1ShareNoSessionAfterVerdict(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newNF1Lab(t)
		s := l.send(t, tree(t))
		in := l.claim(t, s.o.Code)
		if _, err := in.Accept(l.ctx, t.TempDir(), nil); err != nil {
			t.Fatalf("accept: %v", err)
		}
		if err := <-s.done; err != nil {
			t.Fatalf("run: %v", err)
		}
		id, _ := manifestDigest(in.Offer.Manifest)
		if err := l.session(t, in, id); err == nil {
			t.Fatal("a session after the verdict was served")
		}
	})
}

// restart is f.Restart: its new rendezvous binds the sim nf1 relay's
// addresses too (simNF1).
func restart(f *anonrelaytest.Relay) {
	f.Restart()
	f.RV.NF1Hosts = []string{simNF1Host}
}
