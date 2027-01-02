// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/peerlink/quiclink"
)

// A relay that lies about addresses: it answers each end's address check
// with a UDP port of its own and forwards between the two. The ends' QUIC
// connection holds end to end, and every byte still crosses the relay, so no
// session on it may be called direct or counted so.

// lyingRelay is such a relay on h: qad its address check, carried the bytes
// its two ports forwarded.
type lyingRelay struct {
	qad     string
	carried atomic.Int64
}

// lieTo makes the relay for the ends whose sockets are a and b.
func lieTo(t *testing.T, h *memHost, a, b *DirectEndpoint) *lyingRelay {
	t.Helper()
	r := &lyingRelay{}
	real := [2]netip.AddrPort{loopbackOf(a), loopbackOf(b)}
	ports := [2]*memSock{h.listen(t), h.listen(t)} // ports[i] stands for the end real[i]
	for i := range ports {
		go func() {
			buf := make([]byte, 2048)
			for {
				n, _, err := ports[i].ReadFrom(buf)
				if err != nil {
					return
				}
				r.carried.Add(int64(n))
				// what the other end sent to real[i]'s stand-in arrives from
				// its own stand-in
				_, _ = ports[1-i].WriteTo(buf[:n], net.UDPAddrFromAddrPort(real[i]))
			}
		}()
	}
	ln := qadListenOn(t, newTestOrg(t).machine(t, "relay", nil, time.Hour, false), h.listen(t))
	go func() {
		for {
			q, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				named := ports[0]
				if from, _ := netip.ParseAddrPort(q.RemoteAddr().String()); from.Port() == real[1].Port() {
					named = ports[1]
				}
				if s, err := q.OpenUniStream(); err == nil {
					_, _ = io.WriteString(s, named.addr())
					_ = s.Close()
				}
				<-q.Context().Done()
			}()
		}
	}()
	r.qad = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), ln.Addr().(*net.UDPAddr).AddrPort().Port()).String()
	return r
}

func loopbackOf(e *DirectEndpoint) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), e.ownAddr().Port())
}

// notDirect checks a session moved to the lying relay's forwarder: its
// path, its event and its bytes are not called direct.
func (r *lyingRelay) notDirect(t *testing.T, d *DirectClient, ds *DirectSession, e PathEvent, sent int) {
	t.Helper()
	if n := r.carried.Load(); n < int64(sent) {
		t.Fatalf("the relay forwarded %d bytes of %d: the session did not cross it", n, sent)
	}
	if e.Path == PathDirect || ds.Path() == PathDirect {
		t.Errorf("the relay carries every byte and the session says %q (event %q)", ds.Path(), e.Path)
	}
	if st := d.Stats(); st.DirectSent != 0 || st.DirectReceived != 0 || st.PunchedSent == 0 || st.Sessions[PathDirect] != 0 {
		t.Errorf("bytes the relay forwarded counted direct: %+v", st)
	}
}

// deadHost is a host candidate no path reaches: an end that also names one
// does not make the relay's address its own.
var deadHost = netip.MustParseAddrPort("192.0.2.9:9")

func TestRelayCannotCarryASessionThatSaysDirect(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r := newDirectRig(t, directReflexive, rigMem)
		agent := r.l.targets.services.direct.ep
		agent.hosts = []netip.AddrPort{deadHost}
		relay := lieTo(t, r.host, agent, r.d.ep)
		r.l.targets.qad = tunnelQAD(relay.qad)
		ds, tc, events := r.session(t)
		const n = 1 << 20
		var e PathEvent
		echo(t, tc, n, func() { e = waitPath(t, events, PathDirect) })
		relay.notDirect(t, r.d, ds, e, n)
	})
}

func TestRelayCannotCarryAnNF1SessionThatSaysDirect(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r := newNF1Rig(t, directReflexive, rigMem)
		agent := r.l.targets.services.direct.ep
		agent.hosts = []netip.AddrPort{deadHost}
		relay := lieTo(t, r.host, agent, r.d.ep)
		r.l.targets.qad = tunnelQAD(relay.qad)
		ds, tc := r.handshake(t)
		events := r.run(t, ds, tc)
		const n = 1 << 20
		var e PathEvent
		echo(t, tc, n, func() { e = waitPath(t, events, PathDirect) })
		relay.notDirect(t, r.d, ds, e, n)
	})
}

// TestDirectAtTheAgentsOwnAddress: a path to an address the agent's
// machine knows itself is direct, whatever the relay also answered.
func TestDirectAtTheAgentsOwnAddress(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r := newDirectRig(t, directReflexive, rigMem)
		agent := r.l.targets.services.direct.ep
		agent.hosts = []netip.AddrPort{loopbackOf(agent)}
		ds, tc, events := r.session(t)
		var e PathEvent
		echo(t, tc, 1<<16, func() { e = waitPath(t, events, PathDirect) })
		if e.Path != PathDirect || ds.Path() != PathDirect {
			t.Fatalf("event %q, path %q, want direct", e.Path, ds.Path())
		}
		if st := r.d.Stats(); st.DirectSent == 0 || st.PunchedSent != 0 {
			t.Fatalf("stats %+v, want the bytes counted direct", st)
		}
	})
}

// TestOwnAddresses: this machine's own addresses are its interfaces' and
// its gateway's mapping, not one the relay answered.
func TestOwnAddresses(t *testing.T) {
	t.Parallel()
	host, mapped, named := netip.MustParseAddrPort("192.168.1.2:1"), netip.MustParseAddrPort("203.0.113.1:2"), netip.MustParseAddrPort("203.0.113.1:3")
	e := &DirectEndpoint{hosts: []netip.AddrPort{host}}
	e.mappedAt.Store(&mapped)
	got := e.ownOf([]netip.AddrPort{named, mapped, host})
	if len(got) != 2 || got[0] != mapped.String() || got[1] != host.String() {
		t.Fatalf("own %v, want %v and %v", got, mapped, host)
	}
	if as, err := e.candidates(got); err != nil || len(as) > quiclink.MaxCandidates {
		t.Fatalf("own %v does not read back: %v", got, err)
	}
}
