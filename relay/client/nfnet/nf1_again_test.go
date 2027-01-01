// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/internal/quicfirst"
	"github.com/nfltr/nfltr/relay/client/internal/relaydial"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// againDialer is a Dialer to r and a target at its address.
func againDialer(t *testing.T, r *quicNF1Relay) (*Dialer, Target) {
	t.Helper()
	d, err := NewDialer(r.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	l, _, err := nf1.Mint(quicNF1RelayAddr)
	if err != nil {
		t.Fatal(err)
	}
	return d, Target{Kind: AddressTarget, Address: l.Address()}
}

// TestQUICAgainFindsQUIC: QUIC that failed is found within 10 s of the
// network letting it through, the memory of the failure ends, and the next
// session's data connection is the one that was found, no other dialled (a
// control session leaves it);
// one that no session takes ends after its hold.
func TestQUICAgainFindsQUIC(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newQUICNF1Relay(t)
		d, to := againDialer(t, r)
		quicfirst.Failed(&d.quicFailed, quicNF1RelayAddr, time.Now())
		r.net.SetDown(true)
		time.AfterFunc(33*time.Second, func() { r.net.SetDown(false) })
		start := time.Now()
		open := func(ctx context.Context) (*dataplane.Session, *dataplane.Mux) {
			s, mux, err := d.nf1OpenOn(ctx, to.Address, true)
			if err != nil {
				t.Fatal(err)
			}
			return s, mux
		}
		ends := func(s *dataplane.Session, mux *dataplane.Mux) {
			_ = s.Close()
			d.dropMux(mux, true)
			<-r.ended
		}
		if err := d.QUICAgain(r.ctx(t), to); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took < 33*time.Second || took > 43*time.Second+time.Second/2 {
			t.Errorf("QUIC was found after %v, want within 10 s of 33 s", took)
		}
		if quicfirst.FailedRecently(&d.quicFailed, quicNF1RelayAddr) {
			t.Error("the network is still remembered as one without QUIC")
		}
		ends(open(relaydial.WithNF1Control(r.ctx(t)))) // on a connection of its own
		dials := r.socks.Load()
		s, mux := open(r.ctx(t))
		if n := r.socks.Load(); n != dials || r.tcp.Load() != 0 {
			t.Errorf("the next session dialled: %d QUIC sockets after %d, %d TCP dials", n, dials, r.tcp.Load())
		}
		if d.muxOnTCP(mux) {
			t.Error("a QUIC data connection is said to ride TCP")
		}
		bubbleWait(2 * keptHold) // its hold is no end of a taken one
		if _, err := s.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(s, make([]byte, 4)); err != nil {
			t.Fatal(err)
		}
		ends(s, mux)

		start = time.Now() // QUIC passed the last time: the next dial waits for nothing
		if err := d.QUICAgain(r.ctx(t), to); err != nil || time.Since(start) >= time.Second {
			t.Fatalf("the next dial after one that came up: %v after %v", err, time.Since(start))
		}
		start = time.Now()
		<-r.ended
		if held := time.Since(start); held < keptHold-time.Second || held > keptHold+time.Second {
			t.Errorf("a connection no session took ended after %v, want %v", held, keptHold)
		}
	})
}

// TestQUICAgainIsBounded: a network that blocks UDP for good sees 40 dials
// of one Dialer, however often it is asked, and then none; a relay that
// answers and refuses sees one; and a context's end ends the wait at once.
func TestQUICAgainIsBounded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newQUICNF1Relay(t)
		d, to := againDialer(t, r)
		r.net.SetDown(true)
		ctx, cancel := context.WithTimeout(r.ctx(t), 12*time.Second)
		start := time.Now()
		if err := d.QUICAgain(ctx, to); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 12*time.Second {
			t.Errorf("a wait whose context ended after 12 s: %v after %v", err, time.Since(start))
		}
		cancel()
		ctx, cancel = context.WithTimeout(r.ctx(t), time.Hour) // the 40 take 33 minutes; dials without end stop here
		defer cancel()
		for range 3 {
			if err := d.QUICAgain(ctx, to); !errors.Is(err, ErrNoQUIC) {
				t.Errorf("QUICAgain with UDP blocked for good = %v, want ErrNoQUIC", err)
			}
		}
		if n := r.socks.Load(); n < 40 || n > 41 { // the one the context ended counts for none
			t.Errorf("%d dials, want 40", n)
		}
		if n := r.tcp.Load(); n != 0 {
			t.Errorf("%d TCP dials", n)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		r := newQUICNF1Relay(t)
		d, to := againDialer(t, r)
		r.reset.Store(true)
		go func() { <-r.ended }()
		if err := d.QUICAgain(r.ctx(t), to); !errors.Is(err, ErrNoQUIC) {
			t.Errorf("QUICAgain at a relay that takes no data connection over QUIC = %v, want ErrNoQUIC", err)
		}
		if quicfirst.FailedRecently(&d.quicFailed, quicNF1RelayAddr) {
			t.Error("a refusal was remembered as a UDP failure")
		}
		if n := r.socks.Load(); n != 1 {
			t.Errorf("%d dials, want 1", n)
		}
	})
}
