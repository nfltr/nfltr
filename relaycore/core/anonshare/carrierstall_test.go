// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

// stalledHTTP opens a confirmed pair whose sender sends records until its
// Send fails (the error on gone) and whose receiver reads none; both
// mailboxes go on held (endHeld).
func stalledHTTP(t *testing.T, cl *Client, held *[]*HTTPMailbox) (gone <-chan error) {
	return stalledHTTPAfter(t, cl, 0, held)
}

// stalledHTTPAfter is stalledHTTP whose receiver reads n records first
// (a transfer stalled mid-flight).
func stalledHTTPAfter(t *testing.T, cl *Client, n int, held *[]*HTTPMailbox) (gone <-chan error) {
	t.Helper()
	ctx := context.Background()
	o, err := cl.Open(ctx, KindPair, 0)
	if err != nil {
		t.Fatal(err)
	}
	snd := o.Mailbox.(*HTTPMailbox)
	*held = append(*held, snd)
	rcv, err := cl.ClaimSID(ctx, o.SID)
	if err != nil {
		t.Fatal(err)
	}
	*held = append(*held, rcv)
	confirm(t, snd, rcv)
	go func() {
		for range n {
			if _, err := rcv.Recv(ctx); err != nil {
				return
			}
		}
	}()
	ch := make(chan error, 1)
	go func() {
		for {
			if err := snd.Send(ctx, Frame{FrameWord, make([]byte, 16<<10)}); err != nil {
				ch <- err
				return
			}
		}
	}()
	return ch
}

// endHeld closes the held mailboxes and waits out the relay's Abandon, so
// the bubble ends with no carrier, mailbox or session left (a held
// share's relay goroutines wait on its box: synctest's "blocked
// goroutines remain" under -race, make ci c30fec1).
func endHeld(held []*HTTPMailbox) {
	for _, mb := range held {
		_ = mb.Close()
	}
	sleepIn(Abandon + 10*time.Second)
	synctest.Wait()
}

// TestStalledCarrierClosedAtAbandon: a transfer over real carriers whose
// receiver reads nothing is closed by the relay at Abandon (its held
// record not written), the sender told; the relay holds no session after.
func TestStalledCarrierClosedAtAbandon(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rv, cl, open := carrierRelay(t, DefaultLimits)
		var held []*HTTPMailbox
		defer func() { endHeld(held) }()
		gone := stalledHTTPAfter(t, cl, 16, &held)
		select {
		case err := <-gone:
			t.Logf("the stalled sender: %v", err)
		case <-afterIn(Abandon + 30*time.Second):
			t.Fatalf("a stalled transfer held %v past the relay's Abandon (%v): the relay does not close it", Abandon+30*time.Second, Abandon)
		}
		if n := rv.Len(); n != 0 {
			t.Fatalf("the relay holds %d sessions after the stalled one closed", n)
		}
		sleepIn(10 * time.Second)
		if n := open.Load(); n != 0 {
			t.Fatalf("the relay holds %d connections open after the stalled share closed", n)
		}
	})
}

// TestStalledCarrierCapEvictsOldest: at the 1 GiB share relay's stalled
// cap (36, nf1.anon.share_stalled) over real carriers, the 37th stalled
// transfer closes the oldest (errEvicted) well before Abandon; the 36
// newer stay held (the scaling check's gate 7; mutants
// carrier-no-evict, carrier-evict-newest).
func TestStalledCarrierCapEvictsOldest(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const capN = 36
		lim := testLimits // a source's hourly opens and its sessions past 37
		lim.Stalled = capN
		_, cl, _ := carrierRelay(t, lim)
		var held []*HTTPMailbox
		defer func() { endHeld(held) }()
		var gone []<-chan error
		for range capN {
			gone = append(gone, stalledHTTP(t, cl, &held))
			sleepIn(10 * time.Millisecond)
		}
		sleepIn(StallAfter + time.Second)
		for i, g := range gone {
			select {
			case err := <-g:
				t.Fatalf("stalled transfer %d closed at the cap %d, before the %dth: %v", i, capN, capN+1, err)
			default:
			}
		}
		gone = append(gone, stalledHTTP(t, cl, &held))
		select {
		case err := <-gone[0]:
			if !errors.Is(err, errEvicted) {
				t.Fatalf("the oldest stalled sender: %v, want %v", err, errEvicted)
			}
		case <-afterIn(StallAfter + 5*time.Second):
			t.Fatalf("the %dth stalled transfer did not close the oldest within %v (cap %d)", capN+1, StallAfter+5*time.Second, capN)
		}
		for i, g := range gone[1:] {
			select {
			case err := <-g:
				t.Fatalf("stalled transfer %d (newer, within the cap) closed: %v", i+1, err)
			default:
			}
		}
	})
}

// TestOpenClaimKeepNoConnection: a party's open leaves no connection at the
// relay once answered, nor a claim, whose request is the carrier's own, once
// its mailbox is closed: a carrier dials its own, so a
// kept-alive one would idle there until the caller's Transport drops it
// (the client's own HTTP/1.1 clone: the caller's CloseIdleConnections
// never reaches it; the scaling check's gate 4 counted one a party
// after every share had ended).
func TestOpenClaimKeepNoConnection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, relay, open := carrierRelay(t, DefaultLimits)
		cl := &Client{HTTP: &http.Client{Transport: &http.Transport{DialContext: relay.HTTP.Transport.(*http.Transport).DialContext}}, Base: relay.Base} // kept alive: the Transport's default
		ctx := context.Background()
		o, err := cl.Open(ctx, KindPair, 0)
		if err != nil {
			t.Fatal(err)
		}
		none := func(after string) {
			t.Helper()
			deadline := time.Now().Add(5 * time.Second)
			for open.Load() != 0 && time.Now().Before(deadline) {
				sleepIn(10 * time.Millisecond)
			}
			if n := open.Load(); n != 0 {
				t.Fatalf("the relay holds %d connections after %s: kept alive in the client's own pool", n, after)
			}
		}
		none("an open was answered (no carrier yet)")
		mb, err := cl.ClaimSID(ctx, o.SID)
		if err != nil {
			t.Fatal(err)
		}
		_ = mb.Close()
		none("a claim's mailbox was closed")
	})
}
