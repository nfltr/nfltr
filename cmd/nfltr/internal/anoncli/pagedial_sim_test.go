// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nf1/visitor"
	"github.com/nfltr/nfltr/relay/client/nf1/visitor/visitortest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/p2p"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
)

// A share from the CLI to a receiving browser page (pagedial.go), in a
// bubble: the sender is the real one (its nf1 agent serves the page's
// data channels with the relay client's p2p.BrowserDirect), the page's
// sessions are pageDialer's over the sim relay's nf1 WebSocket and, for
// its direct path, pion on an in-memory network (in a browser: its own
// RTCPeerConnection).

// pageShare is one such share's lab.
type pageShare struct {
	*nf1Lab
	net     *visitortest.Lab // the direct path's network
	dcs     atomic.Int32     // the data channel sessions the sender served
	ctls    atomic.Int32     // the control sessions it served
	filter  func(net.IP) bool
	session func(tc net.Conn) net.Conn // each data channel's session at the sender (nil: as it is)
	mu      sync.Mutex
	reports map[string]anonshare.Counted
}

// newPageShare is a lab whose relay route carries rate bytes a second
// and whose direct path delays each packet by delay.
func newPageShare(t *testing.T, rate int64, delay time.Duration) *pageShare {
	t.Helper()
	n := simNet(t)
	l := &pageShare{nf1Lab: newNF1Lab(t), net: visitortest.NewLab(t, delay), reports: map[string]anonshare.Counted{}}
	te := tenv(t)
	te.nf1Direct = nil // DirectOn: the sender takes direct paths
	slow := anonrelaytest.NewLossy(1, 0, time.Millisecond)
	slow.SetRate(rate)
	t.Cleanup(slow.Stop)
	relayDial := slow.HTTPClient(n).Transport.(*http.Transport).DialContext
	te.nf1Agent = func(ctx context.Context) context.Context {
		ctx = agenttest.WithFailingInterfaces(agenttest.WithDialRelay(ctx, relayDial))
		ctx = agenttest.WithDirectNet(ctx, func() net.PacketConn { return n.ListenUDPAt(udpAt(wanSender)) })
		return agenttest.WithBrowserNet(ctx, l.net.Agent)
	}
	te.browserDirect = func(string) agent.BrowserDirect { return &countedDirect{&p2p.BrowserDirect{IPFilter: l.filter}, l} }
	dial := te.nf1Config("").DialRelay
	te.nf1Open = func(ctx context.Context, tg nfnet.Target, first []byte) (nf1Session, error) {
		return openNF1WS(ctx, dial, tg.Address, first)
	}
	te.nf1Visitor = func(a capaddr.Address) *visitor.Direct {
		return visitor.Start(visitor.Config{Addr: a, NewPeer: visitortest.NewPeer(l.net.Page),
			WS: func(ctx context.Context) (net.Conn, error) { return visitortest.Upgrade(ctx, dial, a) }})
	}
	l.relay.RV.OnReport = func(r anonshare.Counted) { l.mu.Lock(); l.reports[r.Role] = r; l.mu.Unlock() }
	return l
}

// settle waits out the relay's WebSocket idle bound before the test
// returns (a bubble's clock stops there). A relayed session the page
// closed to move the share is a half close at the relay: the sender
// streams on into the relay's window, and the relay's write then waits
// for the page's credit until that bound ends the session.
func (l *pageShare) settle() {
	ctx, cancel := context.WithTimeout(context.Background(), 11*time.Minute)
	defer cancel()
	<-ctx.Done()
}

func (l *pageShare) report(role string) anonshare.Counted {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reports[role]
}

// countedDirect is the sender's browser direct path, its sessions counted
// and handed through the lab's session.
type countedDirect struct {
	b *p2p.BrowserDirect
	l *pageShare
}

func (c *countedDirect) ServeBrowser(ctx context.Context, ctl net.Conn, l *nf1.Listener, serve func(context.Context, net.Conn)) {
	c.l.ctls.Add(1)
	c.b.ServeBrowser(ctx, ctl, l, func(ctx context.Context, tc net.Conn) {
		c.l.dcs.Add(1)
		if c.l.session != nil {
			tc = c.l.session(tc)
		}
		serve(ctx, tc)
	})
}

// cutAfter is tc, its data channel closed under it (no clean end) once
// it wrote n bytes: a channel that breaks mid-transfer.
type cutAfter struct {
	net.Conn
	left atomic.Int64
}

func (c *cutAfter) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if c.left.Add(-int64(n)) <= 0 {
		if raw, ok := c.Conn.(interface{ NetConn() net.Conn }); ok {
			_ = raw.NetConn().Close()
		}
	}
	return n, err
}

// TestPageShareMovesToTheDataChannel: the share starts relayed (1 MiB/s),
// moves to the data channel once a session is open on it, and ends there:
// both ends are told direct, the page reports direct-webrtc, and the
// transfer takes a fraction of the relay's time.
func TestPageShareMovesToTheDataChannel(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newPageShare(t, 1<<20, 0)
		defer l.settle()
		var slog, rlog pathLog
		start := time.Now()
		phoneShare(t, l.nf1Lab, 8<<20, &slog, &rlog, nil)
		took := time.Since(start)
		synctest.Wait()
		if got := rlog.list(); len(got) == 0 || got[len(got)-1] != ReasonDirectWebRTC {
			t.Fatalf("the page's paths %v, want %s at the end", got, ReasonDirectWebRTC)
		}
		if got := slog.list(); !slices.Contains(got, ReasonDirectInternet) {
			t.Fatalf("the sender's paths %v, want direct", got)
		}
		if r := l.report("recv"); r.Path != ReasonDirectWebRTC || r.Reason != anonshare.ReportNone {
			t.Fatalf("the page reported %+v, want %s", r, ReasonDirectWebRTC)
		}
		if l.dcs.Load() == 0 || l.ctls.Load() != 1 {
			t.Fatalf("the sender served %d data channel sessions on %d control sessions, want some on 1", l.dcs.Load(), l.ctls.Load())
		}
		if took > 4*time.Second {
			t.Fatalf("8 MiB took %v: the relay alone (1 MiB/s) takes 8 s, the data channel should have carried most", took)
		}
	})
}

// TestPageShareStaysRelayedWithNoRoute: a sender that gathers no
// candidate (its UDP blocked), and a network that drops every UDP packet
// between the two: the share stays on the relay, told no-route (at the
// sender's answer; at the direct path's bound), and completes.
func TestPageShareStaysRelayedWithNoRoute(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		noCandidate   bool
		atLeast, most time.Duration // when no-route is told, from the share's start
	}{
		{"no-candidate", true, 0, 2 * time.Second},
		{"udp-dropped", false, visitor.DefaultWait, visitor.DefaultWait + 2*time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newPageShare(t, 1<<20, 0)
				if tc.noCandidate {
					l.filter = func(net.IP) bool { return false }
				} else {
					l.net.SetUDP(func() bool { return false })
				}
				var slog, rlog pathLog
				start := time.Now()
				var told atomic.Int64
				rlog.seen = func(_ bool, why string) {
					if why == ReasonNoRoute {
						told.CompareAndSwap(0, int64(time.Since(start)))
					}
				}
				phoneShare(t, l.nf1Lab, 14<<20, &slog, &rlog, nil)
				synctest.Wait()
				if got := rlog.list(); !slices.Contains(got, ReasonNoRoute) || slices.Contains(got, ReasonDirectWebRTC) {
					t.Fatalf("the page's paths %v, want %s and never direct", got, ReasonNoRoute)
				}
				if at := time.Duration(told.Load()); at < tc.atLeast || at > tc.most {
					t.Fatalf("%s told after %v, want within [%v, %v]", ReasonNoRoute, at, tc.atLeast, tc.most)
				}
				if r := l.report("recv"); r.Path != "relay" || r.Reason != ReasonNoRoute {
					t.Fatalf("the page reported %+v, want relay, %s", r, ReasonNoRoute)
				}
				if l.dcs.Load() != 0 {
					t.Fatalf("the sender served %d data channel sessions, want none", l.dcs.Load())
				}
			})
		})
	}
}

// TestPageShareDirectLostFinishesOnTheRelay: the data channel breaks under
// the direct path's first session, 2 MiB into it, or 300 ms after the
// sender admitted it, while it waits for the move (the receive's first
// sign is then its own write): that session ends as moved, the share goes
// on relayed from what was written (direct-lost) and completes with every
// byte as sent; no second direct session is tried.
func TestPageShareDirectLostFinishesOnTheRelay(t *testing.T) {
	t.Parallel()
	for name, cut := range map[string]func(tc net.Conn) net.Conn{
		"mid-transfer": func(tc net.Conn) net.Conn {
			c := &cutAfter{Conn: tc}
			c.left.Store(2 << 20)
			return c
		},
		"before its first chunk": func(tc net.Conn) net.Conn {
			time.AfterFunc(300*time.Millisecond, func() { _ = tc.(interface{ NetConn() net.Conn }).NetConn().Close() })
			return tc
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newPageShare(t, 1<<20, 0)
				defer l.settle()
				l.session = cut
				var slog, rlog pathLog
				phoneShare(t, l.nf1Lab, 8<<20, &slog, &rlog, nil)
				synctest.Wait()
				got := rlog.list()
				if !slices.Contains(got, ReasonDirectWebRTC) || got[len(got)-1] != ReasonDirectLost {
					t.Fatalf("the page's paths %v, want %s, then %s at the end", got, ReasonDirectWebRTC, ReasonDirectLost)
				}
				if r := l.report("recv"); r.Path != "relay" || r.Reason != ReasonDirectLost {
					t.Fatalf("the page reported %+v, want relay, %s", r, ReasonDirectLost)
				}
				if n := l.dcs.Load(); n != 1 {
					t.Fatalf("the sender served %d data channel sessions, want 1 (a lost path is not tried again)", n)
				}
			})
		})
	}
}

// TestPageStaysDirectStartsNoComparison: with stay (the direct browser
// cells' engine) a moved share's first direct bytes start no comparison;
// without it they do.
func TestPageStaysDirectStartsNoComparison(t *testing.T) {
	t.Parallel()
	for _, stay := range []bool{false, true} {
		p := &pageDialer{stay: stay, moved: true}
		p.count(true, 1)
		if compared := p.timer != nil; compared == stay {
			t.Errorf("stay %v: a comparison started: %v, want %v", stay, compared, !stay)
		}
		if p.timer != nil {
			p.timer.Stop()
		}
	}
}

// TestPageShareRelayFasterGoesBack: a direct path far slower than the
// relay (each packet 150 ms late, one in ten lost) carries the share for
// the comparison's second; the relay measured 1.5 times faster or more,
// so the share goes back to it once (relay-faster) and ends there.
func TestPageShareRelayFasterGoesBack(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newPageShare(t, 4<<20, 150*time.Millisecond)
		defer l.settle()
		var k atomic.Int64
		l.net.SetUDP(func() bool { return k.Add(1)%10 != 0 })
		var slog, rlog pathLog
		phoneShare(t, l.nf1Lab, 40<<20, &slog, &rlog, nil)
		synctest.Wait()
		got := rlog.list()
		if count(got, ReasonRelayFaster) != 1 || !slices.Contains(got, ReasonDirectWebRTC) || got[len(got)-1] != ReasonRelayFaster {
			t.Fatalf("the page's paths %v, want %s, then one %s at the end", got, ReasonDirectWebRTC, ReasonRelayFaster)
		}
		if r := l.report("recv"); r.Path != "relay" || r.Reason != ReasonRelayFaster {
			t.Fatalf("the page reported %+v, want relay, %s", r, ReasonRelayFaster)
		}
	})
}

// TestPageShareSlowSaveIsNotASlowPath: the page's save waits 2.5 s for
// the browser's disk just after the share moved to the data channel, which
// is far faster than the relay (4 MiB/s). That wait is the page's, not the
// path's: the comparison leaves it out and the share stays direct. (2.5 s:
// past pageCompare, and before the 3 s probe that finds pion's receive
// window open again; a browser's stays open, it hands the page every
// message.)
func TestPageShareSlowSaveIsNotASlowPath(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newPageShare(t, 4<<20, 0)
		defer l.settle()
		var slog, rlog pathLog
		var once sync.Once
		phoneShare(t, l.nf1Lab, 40<<20, &slog, &rlog, func(int64) {
			if !slices.Contains(rlog.list(), ReasonDirectWebRTC) {
				return
			}
			once.Do(func() { // on the receive's write: nothing more is read until it returns
				ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
				defer cancel()
				<-ctx.Done()
			})
		})
		synctest.Wait()
		if got := rlog.list(); slices.Contains(got, ReasonRelayFaster) || len(got) == 0 || got[len(got)-1] != ReasonDirectWebRTC {
			t.Fatalf("the page's paths %v, want %s at the end and never %s", got, ReasonDirectWebRTC, ReasonRelayFaster)
		}
	})
}

// TestPageShareSlowSaveKeepsASlowPathMeasured: the same save on a direct
// path that is far slower than the relay. What arrived during the save is
// read at once after it, and does not make the path look fast: the share
// still goes back to the relay.
func TestPageShareSlowSaveKeepsASlowPathMeasured(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newPageShare(t, 4<<20, 150*time.Millisecond)
		defer l.settle()
		var k atomic.Int64
		l.net.SetUDP(func() bool { return k.Add(1)%10 != 0 })
		var slog, rlog pathLog
		var once sync.Once
		phoneShare(t, l.nf1Lab, 40<<20, &slog, &rlog, func(int64) {
			if !slices.Contains(rlog.list(), ReasonDirectWebRTC) {
				return
			}
			once.Do(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
				defer cancel()
				<-ctx.Done()
			})
		})
		synctest.Wait()
		if got := rlog.list(); count(got, ReasonRelayFaster) != 1 || got[len(got)-1] != ReasonRelayFaster {
			t.Fatalf("the page's paths %v, want one %s at the end", got, ReasonRelayFaster)
		}
	})
}
