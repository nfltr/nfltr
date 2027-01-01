// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// killedQUICBound is the most a sender may wait for "the receiver left"
// after its receiver dies on a QUIC carrier: AckWait's minute. Measured
// (bubble time, deterministic): 32.6 s with records in flight (32.1 s
// idle), the relay's QUIC connection judged dead by link's liveness
// (link.LivenessDefault, 5 s pings, 10 s timeout: about 12.6 s; the
// carrier's own close never sent) plus PeerLeftAfter. Shortening a relay
// timeout is an upper layer's named debt, not this bound's.
const killedQUICBound = time.Minute

// TestPeerKilledOnQUICEndsInMinute (spec/ShareGone.tla GoneByN): the
// share's kill cell on a QUIC carrier. A receiver killed while its
// carrier is QUIC sends nothing more (no CONNECTION_CLOSE, no FIN: its
// sockets go silent and its process redials nothing); its sender still
// ends with ErrPeerLeft within killedQUICBound, and not before
// PeerLeftAfter (the relay's detach notice, at the earliest right at the
// kill, starts that timer). The relay pings at PingEvery as deployed.
func TestPeerKilledOnQUICEndsInMinute(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, true)
		qr.tn.ping = 0 // the relay's and the sender's pings and silence bound as deployed
		dead := &atomic.Bool{}
		rtn := *qr.tn
		rtn.udp = func() net.PacketConn { return &mortalPC{PacketConn: qr.net.ListenUDP(), dead: dead} }
		hc := qr.httpClient()
		tr := hc.Transport.(*http.Transport)
		dial := tr.DialContext
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if dead.Load() {
				return nil, errors.New("this process is dead")
			}
			return dial(ctx, network, addr)
		}
		rcl := &Client{HTTP: hc, Base: qr.cl.Base, tune: &rtn}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		o, err := qr.cl.Open(ctx, KindPair, 0)
		if err != nil {
			t.Fatal(err)
		}
		snd := o.Mailbox.(*HTTPMailbox)
		t.Cleanup(func() { _ = snd.Close() })
		rcv, err := rcl.ClaimSID(ctx, o.SID)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rcv.Close() })
		for _, st := range []struct {
			from, to *HTTPMailbox
			f        Frame
		}{
			{rcv, snd, Frame{Kind: FramePAKE, Body: make([]byte, 33)}},
			{snd, rcv, Frame{Kind: FramePAKE, Body: make([]byte, 33)}},
			{rcv, snd, Frame{Kind: FrameConfirm, Body: make([]byte, 32)}},
			{snd, rcv, Frame{Kind: FrameConfirm, Body: make([]byte, 32)}},
		} {
			if err := st.from.Send(ctx, st.f); err != nil {
				t.Fatal(err)
			}
			if _, err := st.to.Recv(ctx); err != nil {
				t.Fatal(err)
			}
		}
		moveToQUIC(t, ctx, rcv)
		sleepIn(time.Second) // both carriers up, the sender told attached
		rcv.cmu.Lock()
		onQUIC := rcv.cur != nil && rcv.cur.quic
		rcv.cmu.Unlock()
		if !onQUIC {
			t.Fatalf("the receiver's carrier is not QUIC (QUIC carriers %d, HTTPS %d)", qr.quic.Load(), qr.tcp.Load())
		}
		// mid-transfer: the sender's records flow, the receiver reads them
		go func() {
			for snd.Send(ctx, Frame{Kind: FrameWord, Body: make([]byte, 16<<10)}) == nil {
			}
		}()
		go func() {
			for _, err := rcv.Recv(ctx); err == nil; _, err = rcv.Recv(ctx) {
			}
		}()
		sleepIn(2 * time.Second)
		start := time.Now()
		dead.Store(true) // killed: its QUIC sockets go silent, it dials nothing more
		_, err = snd.Recv(ctx)
		d := time.Since(start)
		if !errors.Is(err, ErrPeerLeft) {
			t.Fatalf("the sender ended with %v after %v, want ErrPeerLeft", err, d)
		}
		if d < PeerLeftAfter || d > killedQUICBound {
			t.Fatalf("the sender ended %v after the receiver was killed on QUIC, want between %v and %v", d, PeerLeftAfter, killedQUICBound)
		}
		t.Logf("the sender ended %v after its receiver was killed on QUIC", d)
	})
}

// mortalPC is a QUIC socket of a process that can die: once dead, what
// it writes is lost and it reads nothing more (until closed).
type mortalPC struct {
	net.PacketConn
	dead *atomic.Bool
}

func (p *mortalPC) WriteTo(b []byte, a net.Addr) (int, error) {
	if p.dead.Load() {
		return len(b), nil
	}
	return p.PacketConn.WriteTo(b, a)
}

func (p *mortalPC) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, a, err := p.PacketConn.ReadFrom(b)
		if err != nil || !p.dead.Load() {
			return n, a, err
		}
	}
}
