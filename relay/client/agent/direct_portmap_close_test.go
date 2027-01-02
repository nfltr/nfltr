// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// TestPortMapCloseDoesNotWaitForASilentRound: Close returns at once while
// a round asks a gateway that never answers (silentBound, 1.75 s, of PCP,
// NAT-PMP and UPnP waits); the round ends on its own. Close waited for it
// on m.mu, and an org `cat cp` over a direct path exited ~2 s late on a
// network whose gateway is silent (nfltr TestCatParity).
func TestPortMapCloseDoesNotWaitForASilentRound(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		h := newMemHost()
		pc := h.listen(t) // reads, never answers
		ep, err := newDirectEndpoint(h.listen(t))
		if err != nil {
			t.Fatal(err)
		}
		memGateway(t, ep, h)
		ep.gateway, ep.natpmp, ep.ssdp = localGateway, pc.port, pc.port
		got := ep.mapping()
		if _, _, err := pc.ReadFrom(make([]byte, 128)); err != nil { // the round's first ask is in flight
			t.Fatal(err)
		}
		start := time.Now()
		if err := ep.Close(); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d > 100*time.Millisecond {
			t.Fatalf("Close took %v with a round in flight, want under 100 ms", d)
		}
		if a := <-got; a.IsValid() {
			t.Fatalf("a closed endpoint's round mapped %v", a)
		}
	})
}

// TestPortMapCloseDuringAnAskDeletesWhatItGets: a gateway that answers
// only after the endpoint closed maps the port; the round deletes that
// mapping when it ends (spec/PortMap.tla: an ask in flight at the close
// deletes what it got, DeletedOnClose) and offers nothing.
func TestPortMapCloseDuringAnAskDeletesWhatItGets(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		h := newMemHost()
		ep, err := newDirectEndpoint(h.listen(t))
		if err != nil {
			t.Fatal(err)
		}
		dial := h.dialer(t)
		ep.dialUDP = func(at netip.AddrPort) (net.Conn, error) { return dial(t.Context(), "udp", at.String()) }
		ep.loopback = true
		ep.gateway, ep.ssdp, ep.bounds = localGateway, h.listen(t).port, answering(protoPCP, protoNATPMP)
		g := serveGatewayOn(t, ep.pc.LocalAddr().(*net.UDPAddr).Port, false, h)
		// held: a proxy before the gateway that holds every ask until gate.
		held := h.listen(t)
		up, err := dial(t.Context(), "udp", (&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: g.port}).String())
		if err != nil {
			t.Fatal(err)
		}
		defer up.Close() //nolint:errcheck
		asked, gate := make(chan struct{}, 1), make(chan struct{})
		go func() {
			b, r := make([]byte, 2048), make([]byte, 2048)
			for {
				n, from, err := held.ReadFrom(b)
				if err != nil {
					return
				}
				select {
				case asked <- struct{}{}:
				default:
				}
				<-gate
				_, _ = up.Write(b[:n])
				_ = up.SetReadDeadline(time.Now().Add(5 * time.Second))
				if m, err := up.Read(r); err == nil {
					_, _ = held.WriteTo(r[:m], from)
				}
			}
		}()
		ep.natpmp = held.port
		got := ep.mapping()
		<-asked
		closed := make(chan time.Duration, 1)
		go func() { start := time.Now(); _ = ep.Close(); closed <- time.Since(start) }()
		select {
		case d := <-closed:
			if d > 100*time.Millisecond {
				t.Errorf("Close took %v with an ask in flight, want under 100 ms", d)
			}
			close(gate)
		case <-after(t, 2*time.Second):
			close(gate)
			t.Fatal("Close waits for the ask in flight")
		}
		if a := <-got; a.IsValid() {
			t.Fatalf("a closed endpoint's round offered %v", a)
		}
		if l := g.lifetimes(); !slices.Equal(l, []uint32{portMapLifetime, 0}) {
			t.Fatalf("map requests' lifetimes %v, want [%d 0]: the mapping got after the close deleted", l, portMapLifetime)
		}
	})
}
