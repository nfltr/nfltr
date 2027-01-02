// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/spf13/viper"
)

// directSession is one session, both its ends, that began relayed and
// moved to a direct path, on dialers of its own.
func directSession(t *testing.T) (ds *dialers, dialled *session, accepted *nfnet.Conn, began string) {
	t.Helper()
	l := newFaultLab(t, 1, nf1Direct, fault{})
	s, r := l.newProc(), l.newProc()
	r.read = func(int) {}
	addr, _, err := nf1.Mint("relay.test")
	l.must(err)
	addr, err = addr.WithDirect()
	l.must(err)
	ln, err := nfnet.Listen(agenttest.WithDirectNet(agenttest.WithDialRelay(l.base, s.dial), s.listen),
		nfnet.Config{Relay: "relay.test", AgentRelay: l.home.GRPC, Plaintext: true, Token: l.home.Key, Agent: "send-1"},
		"send", nfnet.ListenOptions{Address: addr, Direct: nfnet.DirectOn})
	l.must(err)
	t.Cleanup(func() { _ = ln.Close() })
	tg, err := nfnet.ParseTarget(ln.Address())
	l.must(err)
	ds, err = newDialers(nfnet.Config{Relay: tg.Address.Relay, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
		return r.dial(ctx, "tcp", l.entry.Proxy)
	}})
	l.must(err)
	d, release := ds.take()
	c, err := d.DialTarget(agenttest.WithDirectNet(l.base, r.listen), tg, nfnet.DialOptions{Direct: nfnet.DirectOn})
	l.must(err)
	dialled = ds.session(c, release)
	ac, err := ln.Accept()
	l.must(err)
	accepted = ac.(*nfnet.Conn)
	began = accepted.Info().Path
	for range 60 {
		if c.Info().Path == "direct" {
			return ds, dialled, accepted, began
		}
		pause(time.Second)
	}
	t.Fatal("no direct path formed")
	return
}

// pause waits d on the bubble's clock.
func pause(d time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	<-ctx.Done()
}

func inDirectBubble(t *testing.T, f func(t *testing.T)) {
	viper.Set("nf1.enabled", true)
	viper.Set("nf1.hosts", []string{"relay.test"})
	viper.Set("nf1.anon.enabled", true)
	synctest.Test(t, func(t *testing.T) {
		defer time.Sleep(nf1Linger)
		f(t)
	})
}

// An accepted session says the path it is on, and follows its move: the
// sender's lines name it (they said relayed for every transfer).
func TestAcceptedConnKnowsItsPath(t *testing.T) {
	//serial: sets the relay's process-wide keys (viper), which a test beside it reads
	inDirectBubble(t, func(t *testing.T) {
		ds, c, ac, began := directSession(t)
		pause(time.Second) // the move's last step at this end
		if got := ac.Info().Path; began != "relayed" || got != "direct" {
			t.Errorf("the accepted session began %q and is now %q, want relayed, then direct", began, got)
		}
		_ = c.Reset()
		_ = ds.Close()
		if got := ac.Info().Path; got != "direct" {
			t.Errorf("after its end the accepted session says %q, want its last path, direct", got)
		}
		_ = ac.Close()
	})
}

// dialers.Close holds no lock while its Dialers drain (up to a second, for
// a sender that is slow to close): the progress line reads the sessions
// (inUse) and a session that ends releases its Dialer meanwhile.
func TestDialersCloseHoldsNoLockWhileItDrains(t *testing.T) {
	//serial: sets the relay's process-wide keys (viper), which a test beside it reads
	inDirectBubble(t, func(t *testing.T) {
		ds, c, ac, _ := directSession(t)
		closed := make(chan struct{})
		go func() { defer close(closed); _ = ds.Close() }()
		synctest.Wait()
		select {
		case <-closed:
			t.Fatal("Close did not drain: the test shows nothing")
		default:
		}
		if !ds.mu.TryLock() { // never Lock: a wait for a mutex stops the bubble's clock
			t.Fatal("Close holds the lock while it drains")
		}
		ds.mu.Unlock()
		_ = c.Reset()
		if n := ds.inUse(); n != 0 {
			t.Errorf("%d Dialers in use after the only session's end", n)
		}
		<-closed
		_ = ac.Close()
	})
}
