// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

// udpBlockedLab is a lab whose network drops every datagram, so a receive
// spreads over connections of TCP: its nf1 relay nr has the default limits
// for one source address, dials counts the connections asked of it, and
// legs carries them, slowly.
func udpBlockedLab(t *testing.T) (l *nf1Lab, n *memnettest.Net, nr *relaycoretest.Relay, dials *atomic.Int32, legs *anonrelaytest.Lossy) {
	t.Helper()
	n = simNet(t)
	n.RelayQUIC = true
	n.Router = noUDP{anonrelaytest.NewLossRouter(1, 0, 0)}
	te := tenv(t)
	legs = anonrelaytest.NewLossy(1, 0, 30*time.Millisecond)
	legs.SetRate(130_000)
	t.Cleanup(legs.Stop)
	nf1Viper()
	nr = relaycoretest.NewSim(t, n, "10.0.0.1")
	dial := legs.HTTPClient(n).Transport.(*http.Transport).DialContext
	dials = new(atomic.Int32)
	te.nf1Relay = func(string) nfnet.Config {
		return nfnet.Config{Relay: simNF1Host, AgentRelay: nr.GRPC, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
			dials.Add(1)
			return dial(ctx, "tcp", nr.Proxy)
		}}
	}
	off := nfnet.DirectOff
	te.nf1Direct = &off
	quic := func(ctx context.Context) context.Context {
		ctx = agenttest.WithDirectNet(ctx, func() net.PacketConn { return n.ListenUDP() })
		return agenttest.WithRelayQUIC(ctx, nr.QUIC, nr.QUICTLS)
	}
	te.nf1Agent = func(ctx context.Context) context.Context { return quic(agenttest.WithDialRelay(ctx, dial)) }
	l = newNF1Lab(t)
	l.ctx = quic(l.ctx)
	return l, n, nr, dials, legs
}

// TestSharesBehindOneAddressWhereUDPIsBlocked: five people behind one
// address (an office's NAT that drops every datagram) receive, one
// second apart, from a relay with its default limits for one source address. Each share asks
// for 8 connections, 40 in all, more than the relay takes at once, and the
// address had just used up its first ones when the first person came. Every
// share completes, and they still spread.
func TestSharesBehindOneAddressWhereUDPIsBlocked(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l, n, nr, dials, _ := udpBlockedLab(t)
		const people = 5
		var in [people]*Incoming
		var sent [people]*sendRun
		var src, dst [people]string
		for i := range people {
			src[i], dst[i] = tree(t), t.TempDir()
			big := make([]byte, 3_000_000)
			_, _ = rand.Read(big)
			must(t, os.WriteFile(filepath.Join(src[i], "2026", "big.bin"), big, 0o600))
			sent[i] = l.send(t, src[i])
			in[i] = l.claim(t, sent[i].o.Code)
		}
		// Another program behind the address opened as many connections as
		// the relay takes at once: the first person's own waits for the next.
		// Each looked at the offer for longer than the connection their claim
		// opened ahead stays (nfnet.Dialer.Ready).
		waitFor(16 * time.Second)
		refused := false
		for range 10 + 1 {
			nc, err := n.Dial(l.ctx, "tcp", nr.Proxy)
			must(t, err)
			m, _, err := dataplane.Upgrade(l.ctx, nc, simNF1Host, "", 1<<20)
			if nu, ok := errors.AsType[*dataplane.NoUpgradeError](err); ok && nu.Status == http.StatusTooManyRequests {
				refused = true
				_ = nc.Close()
				break
			}
			must(t, err)
			_ = m.Close()
		}
		if !refused {
			t.Fatal("eleven connections at once and none refused, want 429 (is the address's limit on?)")
		}
		var wg sync.WaitGroup
		for i := range people {
			wg.Go(func() {
				// Each comes once the one before it spread: together, their
				// first sessions would all be in before any extra one.
				after, cancel := context.WithTimeout(l.ctx, time.Duration(i)*time.Second)
				<-after.Done()
				cancel()
				if _, err := in[i].Accept(l.ctx, dst[i], nil); err != nil {
					t.Errorf("person %d: %v", i, err)
				}
			})
		}
		wg.Wait()
		for i := range people {
			if err := <-sent[i].done; err != nil {
				t.Errorf("sender %d: %v", i, err)
				continue
			}
			same(t, src[i], filepath.Join(dst[i], "photos"))
		}
		t.Logf("%d connections asked for", dials.Load())
		if dials.Load() < 3*people {
			t.Errorf("%d connections for %d shares: they did not spread", dials.Load(), people)
		}
	})
}

// TestRelayGoneEndsASpreadShare: the share's relay goes away while a
// receive has its 8 connections open, and is back at once (a crash) or 30 s
// later (a drain and a start), without the share. All 8 fall silent; both
// sides end within 6 s of its return with ErrRelayGone, whatever asks and
// sessions still wait for an answer, and what came is kept.
func TestRelayGoneEndsASpreadShare(t *testing.T) {
	t.Parallel()
	for _, away := range []time.Duration{0, 30 * time.Second} {
		t.Run(away.String(), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l, _, _, dials, legs := udpBlockedLab(t)
				box := anonrelaytest.NewLossy(2, 0, time.Millisecond)
				t.Cleanup(box.Stop)
				tenv(t).trust.Store(lossyTrust(t, box))
				src := filepath.Join(t.TempDir(), "one.bin")
				big := make([]byte, 16<<20)
				_, _ = rand.Read(big)
				must(t, os.WriteFile(src, big, 0o600))
				sent := l.send(t, src)
				in := l.claim(t, sent.o.Code)
				var once sync.Once
				half := make(chan struct{})
				var cut time.Time
				var open int32
				holed := make(chan struct{})
				go func() { // never from xfer's callback
					defer close(holed)
					select {
					case <-half:
					case <-l.ctx.Done():
						return
					}
					cut, open = time.Now(), dials.Load()
					legs.Blackout(time.Hour)
					if away > 0 {
						box.Blackout(away)
					}
					tenv(t).relay.Restart()
				}()
				_, rerr := in.Accept(l.ctx, t.TempDir(), func(got int64) {
					if got >= int64(len(big))/2 {
						once.Do(func() { close(half) })
					}
				})
				rend := time.Now()
				serr := <-sent.done
				send := time.Now()
				<-holed
				if open != 9 { // the receive's 8, and the one ask of its first 10 s (share.Pulse.Ask)
					t.Errorf("%d connections when the relay went away, want 9: the receive did not spread", open)
				}
				var kept ErrKept
				if errors.As(rerr, new(ErrNetworkDead)) || !errors.Is(rerr, ErrRelayGone) || !errors.As(rerr, &kept) || kept.Bytes == 0 {
					t.Errorf("accept: %v, want ErrRelayGone with what came kept", rerr)
				}
				if errors.As(serr, new(ErrNetworkDead)) || !errors.Is(serr, ErrRelayGone) {
					t.Errorf("run: %v, want ErrRelayGone", serr)
				}
				if r, s := rend.Sub(cut), send.Sub(cut); r > away+6*time.Second || s > away+6*time.Second {
					t.Errorf("the receiver ended %v and the sender %v after the relay went away, want %v at most", r, s, away+6*time.Second)
				}
				t.Logf("%d connections; ended after %v and %v: %v; %v", open, rend.Sub(cut), send.Sub(cut), rerr, serr)
			})
		})
	}
}
