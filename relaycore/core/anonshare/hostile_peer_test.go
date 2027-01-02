// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// resumedCarrier serves e on one end of an in-memory connection exactly as
// ServeCarrier serves a request with ResumeHeader on a relay that drains
// carriers (the same carrierOpt), and returns the party's end and a
// channel closed when the carrier ended.
func resumedCarrier(e *RelayEnd) (party net.Conn, done chan struct{}) {
	relay, party := net.Pipe()
	done = make(chan struct{})
	go func() {
		defer close(done)
		defer relay.Close()
		serveCarrier(e, func() (net.Conn, io.Reader, bool) { return relay, relay, true },
			carrierOpt{resume: e.r.Drain, keep: keepChargeOf(context.Background(), e.r.quicNow(), e.r.tune)})
	}()
	return party, done
}

// TestHostileUnackedKeepStaysInsideTheShareCharge: a receiver on a
// resumed carrier that reads every frame and never sends an ACK makes the
// relay keep what it wrote (resume.go hopOut). With a QUIC pool the keep
// past tcpKeepFree is charged to it (TestTCPKeepCharged); a relay without
// one holds the keep at that floor, inside the 1.5 MiB a share is admitted
// at (shareReserve), and writes no more until the receiver's ACK.
func TestHostileUnackedKeepStaysInsideTheShareCharge(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := NewRendezvous(DefaultLimits, nil)
		r.Drain = true // the released relay's default (anon.share.carrier_drain)
		// r.QUIC stays nil: this relay serves no QUIC carriers, so it has no pool
		s, rv := paired(t, r)
		party, done := resumedCarrier(rv)
		go func() { // the hostile receiver: FROM 0, then it reads and never ACKs
			_ = WriteFrame(party, hopNotice(NoticeFrom, 0))
			_, _ = io.Copy(io.Discard, party)
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		const frames = 400 // 25 MiB of the share's 5 GB
		sent := 0
		for ; sent < frames; sent++ {
			if err := s.Send(ctx, rec()); err != nil {
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("frame %d: %v", sent, err)
				}
				break // the relay writes no more until an ACK, so it takes no more
			}
		}
		synctest.Wait()
		kept := rv.hop.down.size()
		_ = party.Close()
		<-done
		r.mu.Lock()
		r.free(rv.b, "test", nil)
		r.mu.Unlock()
		if kept == 0 {
			t.Fatal("the relay kept nothing: the carrier was not a resumed one")
		}
		if kept > shareReserve {
			t.Fatalf("the relay keeps %d bytes (%.1f MiB) for one end whose party never acked, after %d frames (%d bytes) relayed in %v of the relay's clock; a share is admitted at %d bytes (1.5 MiB) and this relay has no pool to charge the rest to: %.0fx its charge an end, both ends %.0f MiB a share, %d shares %.1f GiB",
				kept, float64(kept)/(1<<20), sent, sent*MaxFrame, 30*time.Second-time.Until(deadline(ctx)), shareReserve,
				float64(kept)/shareReserve, 2*float64(kept)/(1<<20), DefaultLimits.Sessions, float64(DefaultLimits.Sessions)*2*float64(kept)/(1<<30))
		}
	})
}

func deadline(ctx context.Context) time.Time { d, _ := ctx.Deadline(); return d }

// held is one share the test's hostile parties keep alive.
type heldShare struct {
	s, rv  *RelayEnd
	opened time.Time
}

// TestHostileFourSourcesCannotHoldEverySession: the admission cap
// (Limits.Sessions, 400) is shared by every source, so a source is held by
// how many sessions it holds at once (Limits.Held) beside its opens an
// hour and its bytes a day. A claimed, confirmed share lives an hour
// with no byte moved, then as long as 64 KiB moves every two minutes, to
// 24 h. Two opening addresses and two claiming addresses, inside every
// budget, never fill the cap: another source's open is never ErrBusy.
func TestHostileFourSourcesCannotHoldEverySession(t *testing.T) {
	t.Parallel()
	clk := newClock()
	r := NewRendezvous(DefaultLimits, clk.now)
	openers := []netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.2")}
	claimers := []netip.Addr{netip.MustParseAddr("203.0.113.3"), netip.MustParseAddr("203.0.113.4")}
	honest := netip.MustParseAddr("198.51.100.200")
	ctx := context.Background()
	word := make([]byte, MaxFrame)
	var held []*heldShare
	var relayed int64
	// open claims and confirms one more share, its two ends attached (two
	// idle connections); false: a budget or the cap refused it.
	open := func(i int) bool {
		o, err := r.Open(KindShare, openers[i], 0)
		if err != nil {
			return false
		}
		s := o.Mailbox.(*RelayEnd)
		s.Attach()
		rv, _, err := r.ClaimChannel(o.Channel, At{}, claimers[i])
		if err != nil {
			t.Fatalf("claim: %v", err)
		}
		rv.Attach()
		confirm(t, s, rv)
		held = append(held, &heldShare{s, rv, clk.now()})
		return true
	}
	const step = 100 * time.Second // inside claimedQuiet (2 min)
	const hours = 36
	var fullAt time.Duration
	refused, tries, longest, run := 0, 0, time.Duration(0), time.Duration(0)
	for at := time.Duration(0); at < hours*time.Hour; at += step {
		// each held share past its quiet first hour moves one 64 KiB frame
		live := held[:0]
		for _, h := range held {
			if clk.now().Sub(h.opened) >= Claimed-step {
				err := h.s.Send(ctx, Frame{Kind: FrameWord, Body: word})
				if err == nil {
					_, err = h.rv.Recv(ctx)
				}
				if errors.Is(err, ErrExpired) && clk.now().Sub(h.opened) >= claimedLife {
					continue // its 24 h ended: replaced below
				}
				if err != nil {
					t.Fatalf("at %v: a held share's frame, %v after its open: %v", at, clk.now().Sub(h.opened), err)
				}
				relayed += MaxFrame
			}
			live = append(live, h)
		}
		held = live
		for i := range openers {
			for len(held) < DefaultLimits.Sessions && open(i) {
			}
		}
		if fullAt == 0 && r.Len() >= DefaultLimits.Sessions {
			fullAt = at
		}
		{ // another source tries to share
			tries++
			o, err := r.Open(KindShare, honest, 0)
			switch {
			case errors.Is(err, ErrBusy):
				refused++
				run += step
				longest = max(longest, run)
			case err != nil && !errors.Is(err, ErrBudget):
				t.Fatalf("at %v: the other source's open: %v", at, err)
			case err == nil: // it leaves at once: its place is free again
				run = 0
				if err := o.Mailbox.Send(ctx, Frame{Kind: FrameClose, Body: []byte(ReasonCancelled)}); err != nil {
					t.Fatal(err)
				}
			}
		}
		clk.add(step)
	}
	if refused > 0 {
		t.Fatalf("2 opening and 2 claiming addresses held all %d sessions from %v on: another source's open was refused (ErrBusy) %d of %d tries over the next %v, %v in a row; it cost them %d idle connections and %.0f MiB an hour relayed between themselves, inside every per-source budget (%d opens an hour, %s a day)",
			DefaultLimits.Sessions, fullAt.Round(time.Minute), refused, tries, (hours*time.Hour - fullAt).Round(time.Hour), longest.Round(time.Minute),
			2*DefaultLimits.Sessions, float64(relayed)/(1<<20)/hours, DefaultLimits.PerHour, Size(DefaultLimits.DayBytes))
	}
}

// FuzzCarrierPeer drives one party's carrier with the fuzz input as its
// bytes: a claimed share's sender or receiver, before or after the
// handshake, on a plain or a resumed carrier, the other end read or left
// alone. Whatever the party writes, its carrier ends once it closes, the
// relay holds no more than its bounds meanwhile, and once the share's
// timers ran nothing of it is left.
func FuzzCarrierPeer(f *testing.F) {
	fr := func(kind byte, body ...byte) []byte {
		return append([]byte{kind, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	}
	cat := func(fs ...[]byte) (out []byte) {
		for _, f := range fs {
			out = append(out, f...)
		}
		return out
	}
	word, from := fr(8, 'a', 'b', 'c'), fr(6, hopNotice(NoticeFrom, 0).Body...)
	// mode: 1 the receiver's carrier, 2 after the handshake, 4 resumed, 8 the
	// other end reads, 16 the other end sends a word first
	f.Add(byte(0), cat(fr(1, make([]byte, 35)...), fr(2, make([]byte, 32)...)))
	f.Add(byte(1), cat(fr(1, make([]byte, 35)...), fr(2, make([]byte, 32)...), word))
	f.Add(byte(2|8), cat(word, word, fr(7, 1, 2, 3), fr(4, []byte(ReasonDone)...)))
	f.Add(byte(2|8), cat(fr(10, []byte("cli direct none 1 2 3")...), word, fr(10, 'x')))
	f.Add(byte(2), fr(9, 1, 2, 3, 4))
	f.Add(byte(2|4|8|16), cat(from, word, fr(6, hopNotice(NoticeAck, 1).Body...), fr(6, byte(NoticePing)), word))
	f.Add(byte(1|2|4|8|16), cat(from, fr(6, hopNotice(NoticeAck, ^uint64(0)).Body...), from))
	f.Add(byte(1|2|4), fr(6, hopNotice(NoticeFrom, 7).Body...))
	f.Add(byte(2|16), fr(6, byte(NoticeDrain)))
	f.Add(byte(3), []byte{8, 0xff, 0xff, 0xff})
	f.Add(byte(2), fr(5, 1))
	f.Fuzz(func(t *testing.T, mode byte, in []byte) {
		synctest.Test(t, func(t *testing.T) {
			r := NewRendezvous(DefaultLimits, nil)
			r.Drain = true
			o, err := r.Open(KindShare, ipA, 0)
			if err != nil {
				t.Fatal(err)
			}
			s := o.Mailbox.(*RelayEnd)
			rv, _, err := r.ClaimChannel(o.Channel, At{}, ipB)
			if err != nil {
				t.Fatal(err)
			}
			if mode&2 != 0 {
				confirm(t, s, rv)
			}
			me, peer := s, rv
			if mode&1 != 0 {
				me, peer = rv, s
			}
			relay, party := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer relay.Close()
				opt := carrierOpt{resume: mode&4 != 0}
				serveCarrier(me, func() (net.Conn, io.Reader, bool) { return relay, relay, true }, opt)
			}()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode&18 == 18 { // the other end sends a word first
				go func() { _ = peer.Send(ctx, Frame{Kind: FrameWord, Body: []byte("word")}) }()
			}
			if mode&8 != 0 { // the other end reads what the relay forwards
				go func() {
					for {
						if _, err := peer.Recv(ctx); err != nil {
							return
						}
					}
				}()
			}
			go func() { _, _ = io.Copy(io.Discard, party) }()
			wrote := make(chan struct{})
			go func() {
				defer close(wrote)
				_ = party.SetWriteDeadline(time.Now().Add(3 * Abandon))
				_, _ = party.Write(in)
			}()
			<-wrote
			synctest.Wait()
			if q := r.Queued(); q > int64(2*Window*MaxFrame) {
				t.Fatalf("the relay queues %d bytes for one share", q)
			}
			if n := me.hop.down.size() + peer.hop.down.size(); n > 2*hopKeep {
				t.Fatalf("the relay keeps %d bytes for one share", n)
			}
			_ = party.Close()
			select {
			case <-done:
			case <-afterIn(3 * Abandon):
				t.Fatalf("the carrier still runs %v after its party closed", 3*Abandon)
			}
			cancel()
			sleepIn(claimedLife + Unclaimed + Quarantine + time.Minute)
			r.Sweep()
			synctest.Wait()
			r.mu.Lock()
			defer r.mu.Unlock()
			if len(r.due) != 0 || len(r.bySID) != 0 || len(r.byCh) != 0 || len(r.byTok) != 0 || len(r.byRID) != 0 || r.queued != 0 || r.stalls.Len() != 0 || r.held != 0 {
				t.Fatalf("left after every timer ran: due %d, sids %d, channels %d, tokens %d, rids %d, queued %d, stalls %d, quarantined %d",
					len(r.due), len(r.bySID), len(r.byCh), len(r.byTok), len(r.byRID), r.queued, r.stalls.Len(), r.held)
			}
		})
	})
}

// TestHostileReportFramesAreCounted: a REPORT is the relay's own frame,
// one an end, 96 bytes at most, and no budget counts its bytes: one larger
// than that ends the box, as any other frame a share never sends does.
func TestHostileReportFramesAreCounted(t *testing.T) {
	t.Parallel()
	lim := DefaultLimits
	lim.Cap, lim.DayBytes = 1<<20, 1<<20 // a 1 MiB share, a 1 MiB day
	r := NewRendezvous(lim, newClock().now)
	s, _ := paired(t, r)
	before := s.b.bytes
	junk := make([]byte, MaxFrame)
	const frames = 4096 // 256 MiB
	for range frames {
		if err := s.Send(context.Background(), Frame{Kind: FrameReport, Body: junk}); err != nil {
			return // a bound holds: the box ended, or the budget refused
		}
		if s.b.bytes > before {
			return // counted
		}
	}
	t.Fatalf("the relay took %d REPORT frames of %d bytes (%d MiB) from one end of a share whose cap and whose source's day are %d MiB: the share is still open and %d bytes of them were counted",
		frames, MaxFrame, frames*MaxFrame>>20, lim.Cap>>20, s.b.bytes-before)
}
