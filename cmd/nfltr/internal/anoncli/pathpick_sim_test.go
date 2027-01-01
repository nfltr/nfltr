// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
)

// A share keeps its direct path unless the relay route is clearly
// faster: a LAN path always, any other compared by goodput after a dwell
// (relay/client/agent pathpick.go).

// Public addresses on the share's sim network: no LAN between them.
var (
	wanSender   = netip.MustParseAddr("198.51.100.1")
	wanReceiver = netip.MustParseAddr("198.51.100.2")
)

// pathLab is a share whose direct path runs through direct (between the
// parties' direct sockets at send and recv) and whose relay route is a
// chain: the sender's agent on one replica, the receiver's sessions on
// another, every party's leg through legs (5 ms each way) and the
// replica hop 10 ms each way: a 40 ms relay round trip.
type pathLab struct {
	*nf1Lab
	proxy   string       // the receiver's replica: where its nf1 sessions dial
	picks   atomic.Int32 // path choices that compared goodputs
	reports sync.Map     // role -> anonshare.Counted
}

func newPathLab(t *testing.T, direct *anonrelaytest.LossRouter, legs *anonrelaytest.Lossy, send, recv netip.Addr) *pathLab {
	n := simNet(t)
	n.Router = direct
	l := &pathLab{nf1Lab: newNF1Lab(t)}
	te := tenv(t)
	te.nf1Direct = nil // DirectOn
	t.Cleanup(legs.Stop)
	hop := anonrelaytest.NewLossy(2, 0, 10*time.Millisecond)
	t.Cleanup(hop.Stop)
	rs := relaycoretest.NewSimReplicas(t, n, hop.HTTPClient(n).Transport.(*http.Transport).DialContext, "10.0.1.1", "10.0.1.2")
	l.proxy = rs[1].Proxy
	dial := legs.HTTPClient(n).Transport.(*http.Transport).DialContext
	te.nf1Relay = func(string) nfnet.Config {
		return nfnet.Config{Relay: simNF1Host, AgentRelay: rs[0].GRPC, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
			return dial(ctx, "tcp", rs[1].Proxy)
		}}
	}
	sender := &agent.DeviceNet{}
	sender.SetAddrs([]netip.Addr{send})
	te.nf1Agent = func(ctx context.Context) context.Context {
		ctx = agenttest.WithFailingInterfaces(agenttest.WithDialRelay(ctx, dial))
		ctx = agenttest.WithDirectNet(ctx, func() net.PacketConn { return n.ListenUDPAt(udpAt(send)) })
		return agent.WithDeviceNet(ctx, sender)
	}
	te.dev.SetAddrs([]netip.Addr{recv})
	ctx := agenttest.WithPathPicks(l.ctx, func(string) { l.picks.Add(1) })
	l.ctx = agenttest.WithFailingInterfaces(agenttest.WithDirectNet(ctx, func() net.PacketConn { return n.ListenUDPAt(udpAt(recv)) }))
	l.relay.RV.OnReport = func(r anonshare.Counted) { l.reports.Store(r.Role, r) }
	return l
}

// report is role's end-of-share report.
func (l *pathLab) report(t *testing.T, role string) anonshare.Counted {
	t.Helper()
	r, ok := l.reports.Load(role)
	if !ok {
		t.Fatalf("no %s report", role)
	}
	return r.(anonshare.Counted)
}

func count(xs []string, x string) int {
	n := 0
	for _, v := range xs {
		if v == x {
			n++
		}
	}
	return n
}

// legsAt is a relay route whose party legs carry rate bytes a second.
func legsAt(rate int64) *anonrelaytest.Lossy {
	b := anonrelaytest.NewLossy(1, 0, 5*time.Millisecond)
	b.SetRate(rate)
	return b
}

// directAt is a direct path losing loss of its datagrams, delay each
// way, rate bytes a second (jitter either way).
func directAt(loss float64, delay time.Duration, rate int64, jitter float64) *anonrelaytest.LossRouter {
	r := anonrelaytest.NewLossRouter(1, loss, delay)
	r.SetRate(rate, jitter)
	return r
}

// TestShareSlowDirectGoesBackToTheRelay: a direct path losing 3% at a
// 200 ms round trip and a quarter of the relay's bandwidth carries the
// share after its upgrade; after the dwell the relay route (40 ms,
// chained) measured faster, so the share goes back to it once
// (relay-faster), ends there, and both reports say so with one switch;
// every byte arrives once.
func TestShareSlowDirectGoesBackToTheRelay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newPathLab(t, directAt(0.03, 100*time.Millisecond, 1<<20, 0), legsAt(4<<20), wanSender, wanReceiver)
		var slog, rlog pathLog
		phoneShare(t, l.nf1Lab, 48<<20, &slog, &rlog, nil)
		synctest.Wait()
		got := rlog.list()
		if count(got, ReasonRelayFaster) != 1 || !slices.Contains(got, ReasonDirectInternet) || got[len(got)-1] != ReasonRelayFaster {
			t.Fatalf("receiver's paths %v, want direct then one %s at the end", got, ReasonRelayFaster)
		}
		for _, role := range []string{"send", "recv"} {
			if r := l.report(t, role); r.Path != "relay" || r.Reason != ReasonRelayFaster || r.Switches != 1 || r.RelayBps <= r.DirectBps {
				t.Errorf("%s reported %+v, want relay, %s, one switch, relay faster", role, r, ReasonRelayFaster)
			}
		}
	})
}

// TestShareLANStaysDirectUnevaluated: on a LAN the direct path is kept
// and never compared, even where the relay route is faster.
func TestShareLANStaysDirectUnevaluated(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newPathLab(t, directAt(0.01, 2*time.Millisecond, 1<<20, 0), legsAt(4<<20), phoneSender, phoneReceiver)
		var slog, rlog pathLog
		phoneShare(t, l.nf1Lab, 24<<20, &slog, &rlog, nil)
		synctest.Wait()
		if got := rlog.list(); !slices.Contains(got, ReasonDirectLAN) || slices.Contains(got, ReasonRelayFaster) {
			t.Fatalf("receiver's paths %v, want %s and never %s", got, ReasonDirectLAN, ReasonRelayFaster)
		}
		if n := l.picks.Load(); n != 0 {
			t.Fatalf("%d goodput comparisons on a LAN path, want none", n)
		}
		if r := l.report(t, "recv"); r.Path != ReasonDirectLAN || r.Switches != 0 {
			t.Fatalf("receiver reported %+v, want %s, no switch", r, ReasonDirectLAN)
		}
	})
}

// TestShareEqualPathsWithJitterStayDirect: a direct path as fast as the
// relay route, its rate varying +-20%, is compared and kept: no switch.
func TestShareEqualPathsWithJitterStayDirect(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newPathLab(t, directAt(0.005, 20*time.Millisecond, 2<<20, 0.2), legsAt(2<<20), wanSender, wanReceiver)
		var slog, rlog pathLog
		phoneShare(t, l.nf1Lab, 48<<20, &slog, &rlog, nil)
		synctest.Wait()
		if got := rlog.list(); slices.Contains(got, ReasonRelayFaster) || !slices.Contains(got, ReasonDirectInternet) {
			t.Fatalf("receiver's paths %v, want direct and no %s", got, ReasonRelayFaster)
		}
		if l.picks.Load() == 0 {
			t.Fatal("the paths were never compared")
		}
		if r := l.report(t, "recv"); r.Path != ReasonDirectInternet || r.Switches != 0 {
			t.Fatalf("receiver reported %+v, want %s, no switch", r, ReasonDirectInternet)
		}
	})
}

// TestShareReturnsToDirectOnceItRecovers: a slow direct path sends the
// share back to the relay route; the direct path then recovers, and the
// retry after the first backoff finds it faster: the share ends direct.
func TestShareReturnsToDirectOnceItRecovers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		direct := directAt(0.03, 100*time.Millisecond, 256<<10, 0)
		l := newPathLab(t, direct, legsAt(1<<20), wanSender, wanReceiver)
		var slog, rlog pathLog
		var once sync.Once
		rlog.seen = func(_ bool, why string) {
			if why == ReasonRelayFaster {
				once.Do(func() { direct.SetLoss(0.005); direct.SetDelay(10 * time.Millisecond); direct.SetRate(8<<20, 0) })
			}
		}
		phoneShare(t, l.nf1Lab, 56<<20, &slog, &rlog, nil)
		synctest.Wait()
		got := rlog.list()
		if count(got, ReasonRelayFaster) != 1 || got[len(got)-1] != ReasonDirectInternet {
			t.Fatalf("receiver's paths %v, want one %s, then direct at the end", got, ReasonRelayFaster)
		}
		if r := l.report(t, "recv"); r.Path != ReasonDirectInternet || r.Switches != 2 {
			t.Fatalf("receiver reported %+v, want %s after two switches", r, ReasonDirectInternet)
		}
	})
}
