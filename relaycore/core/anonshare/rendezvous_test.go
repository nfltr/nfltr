// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// pipe is two mailbox ends with no relay between them: for the session's
// own checks on frames the relay itself would refuse.
func pipe() (Mailbox, Mailbox) {
	a, b := make(chan Frame, 16), make(chan Frame, 16)
	return pipeEnd{in: a, out: b}, pipeEnd{in: b, out: a}
}

type pipeEnd struct{ in, out chan Frame }

func (p pipeEnd) Send(ctx context.Context, f Frame) error {
	select {
	case p.out <- f:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p pipeEnd) Recv(ctx context.Context) (Frame, error) {
	select {
	case f := <-p.in:
		return f, nil
	case <-ctx.Done():
		return Frame{}, ctx.Err()
	}
}

var testLimits = Limits{Cap: 1 << 30, DayBytes: 1 << 30, PerHour: 1000, Channels: 9, Sources: 99, Sessions: 99, Queued: 1 << 30}

func ip(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}) }

// paired opens a share, claims it and passes the handshake's four frames
// through the relay as the session sends them.
func paired(t *testing.T, r *Rendezvous) (s, rv *RelayEnd) {
	t.Helper()
	o, err := r.Open(KindShare, ipA, 0)
	if err != nil {
		t.Fatal(err)
	}
	rv, _, err = r.ClaimChannel(o.Channel, At{}, ipB)
	if err != nil {
		t.Fatal(err)
	}
	s = o.Mailbox.(*RelayEnd)
	confirm(t, s, rv)
	return s, rv
}

// confirm passes the handshake's four frames through the relay as the
// session sends them (the relay forwards no REC before them).
func confirm(t *testing.T, s, rv Mailbox) {
	t.Helper()
	ctx := context.Background()
	for _, step := range []struct {
		from, to Mailbox
		f        Frame
	}{
		{rv, s, Frame{FramePAKE, make([]byte, 33)}},
		{s, rv, Frame{FramePAKE, make([]byte, 33)}},
		{rv, s, Frame{FrameConfirm, make([]byte, 32)}},
		{s, rv, Frame{FrameConfirm, make([]byte, 32)}},
	} {
		if err := step.from.Send(ctx, step.f); err != nil {
			t.Fatal(err)
		}
		if _, err := step.to.Recv(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func rec() Frame { return Frame{FrameWord, append([]byte(nil), make([]byte, MaxFrame)...)} }

func short() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 50*time.Millisecond)
}

// TestWindowHoldsSender: the relay queues at most Window records each way;
// the next Send and Room wait until the receiver takes one
// (WindowBounded, mutant no-window).
func TestWindowHoldsSender(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := NewRendezvous(testLimits, newClock().now)
		s, rv := paired(t, r)
		bg := context.Background()
		for range Window {
			if err := s.Send(bg, rec()); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := short()
		defer cancel()
		if err := s.Send(ctx, rec()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("send past the window: %v, want it held", err)
		}
		if err := s.Room(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("room with a full window: %v", err)
		}
		if q := r.Queued(); q != Window*int64(MaxFrame) {
			t.Fatalf("queued %d bytes, want %d", q, Window*(MaxFrame))
		}
		_, err := rv.Recv(bg)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Room(bg); err != nil {
			t.Fatalf("room after a read: %v", err)
		}
	})
}

// TestRelayTotalHoldsSender: past the relay's queued total a sender of
// another session waits; a read anywhere lets it go (F3).
func TestRelayTotalHoldsSender(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		lim := testLimits
		lim.Queued = MaxFrame
		r := NewRendezvous(lim, newClock().now)
		s1, rv1 := paired(t, r)
		s2, _ := paired(t, r)
		bg := context.Background()
		if err := s1.Send(bg, rec()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := short()
		defer cancel()
		if err := s2.Send(ctx, rec()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("send past the relay's total: %v", err)
		}
		// a new session's handshake is not held by the records of others
		paired(t, r)
		done := make(chan error, 1)
		go func() { done <- s2.Send(bg, rec()) }()
		if _, err := rv1.Recv(bg); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatalf("send after room: %v", err)
		}
	})
}

// TestAbandonFreesAtOnce: an end detached for Abandon closes the session
// as abandoned: the queue dropped, the channel and tokens forgotten, long
// before the 1 h ceiling (AbandonBounded, FreedAtEnd, mutant no-abandon).
func TestAbandonFreesAtOnce(t *testing.T) {
	t.Parallel()
	clk := newClock()
	r := NewRendezvous(testLimits, clk.now)
	s, rv := paired(t, r)
	bg := context.Background()
	// nothing held: a held record would end it as no progress at the same
	// time (TestNoProgressAbandons)
	detach := s.Attach() // the sender stays; the receiver is gone
	defer detach()
	clk.add(Abandon / 2)
	r.Sweep()
	if r.Len() != 1 {
		t.Fatal("session ended before Abandon")
	}
	clk.add(Abandon/2 + time.Second)
	r.Sweep()
	if n, q := r.Len(), r.Queued(); n != 0 || q != 0 {
		t.Fatalf("after abandon: %d sessions, %d bytes queued", n, q)
	}
	if r.End(rv.Token()) != nil || r.End(s.Token()) != nil {
		t.Fatal("a token outlived its session")
	}
	if err := s.Send(bg, rec()); !errors.Is(err, ErrPeerGone) {
		t.Fatalf("sender after abandon: %v", err)
	}
	if _, err := rv.Recv(bg); !errors.Is(err, ErrPeerGone) {
		t.Fatalf("receiver after abandon: %v", err)
	}
}

// TestAttachedEndIsNotAbandoned: an attached end is not abandoned however
// long it stays; the unclaimed deadline still ends the session.
func TestAttachedEndIsNotAbandoned(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r := NewRendezvous(testLimits, clk.now)
		o, err := r.Open(KindShare, ipA, 0)
		if err != nil {
			t.Fatal(err)
		}
		detach := o.Mailbox.(*RelayEnd).Attach()
		defer detach()
		clk.add(Unclaimed - time.Second)
		r.Sweep()
		if r.Len() != 1 {
			t.Fatal("an attached sender was abandoned")
		}
		// the deadline stays the ceiling (mutant no-expiry)
		clk.add(2 * time.Second)
		ctx, cancel := short()
		defer cancel()
		if _, err := o.Mailbox.Recv(ctx); !errors.Is(err, ErrExpired) || r.Len() != 0 {
			t.Fatalf("unclaimed past its deadline: %v, %d sessions", err, r.Len())
		}
	})
}

// TestHandshakeDeadline: a claim whose confirmations do not pass within
// Handshake closes the session; the sender is told at once, not at 1 h
// (F5, HandshakeBounded, mutant no-hs-deadline).
func TestHandshakeDeadline(t *testing.T) {
	t.Parallel()
	clk := newClock()
	r := NewRendezvous(testLimits, clk.now)
	o, err := r.Open(KindShare, ipA, 0)
	if err != nil {
		t.Fatal(err)
	}
	rv, _, err := r.ClaimChannel(o.Channel, At{}, ipB)
	if err != nil {
		t.Fatal(err)
	}
	bg := context.Background()
	if err := rv.Send(bg, Frame{FramePAKE, make([]byte, 33)}); err != nil {
		t.Fatal(err)
	}
	d1, d2 := o.Mailbox.(*RelayEnd).Attach(), rv.Attach() // both stay; the claimer stops
	defer d1()
	defer d2()
	clk.add(Handshake + time.Second)
	r.Sweep()
	if r.Len() != 0 {
		t.Fatal("an unconfirmed claim outlived the handshake deadline")
	}
	if _, err := o.Mailbox.Recv(bg); !errors.Is(err, errStalled) {
		t.Fatalf("sender: %v, want the handshake deadline", err)
	}
}

// TestCloseFreesChannel: a CLOSE forgets the code's channel at once (a
// later claim of it is refused, the next share may take it); the frames
// before it still reach the peer, then the session is gone
// (FreedAtEnd, mutant keep-channel).
func TestCloseFreesChannel(t *testing.T) {
	t.Parallel()
	clk := newClock()
	r := NewRendezvous(testLimits, clk.now)
	s, rv := paired(t, r)
	bg := context.Background()
	if err := s.Send(bg, rec()); err != nil {
		t.Fatal(err)
	}
	if err := s.Send(bg, Frame{FrameClose, []byte(ReasonDone)}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.ClaimChannel(s.b.channel, At{}, ipB); !errors.Is(err, ErrUsedOrWrong) {
		t.Fatalf("claim after CLOSE: %v", err)
	}
	if f, err := rv.Recv(bg); err != nil || f.Kind != FrameWord {
		t.Fatalf("the record before CLOSE: %v %v", f.Kind, err)
	}
	if f, err := rv.Recv(bg); err != nil || f.Kind != FrameClose {
		t.Fatalf("the CLOSE: %v %v", f.Kind, err)
	}
	if n, q := r.Len(), r.Queued(); n != 0 || q != 0 || r.End(rv.Token()) != nil {
		t.Fatalf("after the CLOSE was read: %d sessions, %d bytes", n, q)
	}
	clk.add(Quarantine + time.Second)
	r.Sweep()
	if len(r.byCh) != 0 || len(r.due) != 0 || r.held != 0 {
		t.Fatalf("the channel outlived its quarantine: %d channels, %d in the heap", len(r.byCh), len(r.due))
	}
}

// TestStaleCodeAfterCloseNeverReachesANewShare: a code typed after its
// share closed (or expired) is refused for Quarantine, whatever shares open
// meanwhile, and burns none of them (AnonShare.tla StaleRefused,
// no-quarantine); the channel goes to new shares only after.
func TestStaleCodeAfterCloseNeverReachesANewShare(t *testing.T) {
	t.Parallel()
	clk := newClock()
	r := NewRendezvous(testLimits, clk.now)
	expired, err := r.Open(KindShare, ipA, 0)
	if err != nil {
		t.Fatal(err)
	}
	clk.add(Unclaimed - time.Minute)
	old, err := r.Open(KindShare, ipA, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Mailbox.Send(context.Background(), Frame{FrameClose, []byte(ReasonCancelled)}); err != nil {
		t.Fatal(err)
	}
	clk.add(time.Minute + time.Second) // the first share expires
	r.Sweep()
	if r.byCh[expired.Channel] == nil || r.byCh[expired.Channel].live() {
		t.Fatal("the first share did not expire")
	}
	for i := range 40 { // the pool grows past 9 and 99: every free channel drawn many times over
		o, err := r.Open(KindShare, ip(i), 0)
		if err != nil {
			t.Fatal(err)
		}
		if o.Channel == old.Channel || o.Channel == expired.Channel {
			t.Fatalf("share %d got the channel %d of a share ended a moment ago", i, o.Channel)
		}
	}
	for _, ch := range []int{old.Channel, expired.Channel} {
		if b := r.byCh[ch]; b == nil || b.live() {
			t.Fatalf("the channel %d is not held for its ended share", ch)
		}
		if _, _, err := r.ClaimChannel(ch, At{}, ipB); !errors.Is(err, ErrUsedOrWrong) {
			t.Fatalf("the stale code %d: %v, want ErrUsedOrWrong", ch, err)
		}
	}
	if n := r.Len(); n != 40 {
		t.Fatalf("%d shares live, want the 40 new ones", n)
	}
	clk.add(Quarantine + time.Second)
	r.Sweep()
	if r.byCh[old.Channel] != nil || r.byCh[expired.Channel] != nil {
		t.Fatal("the channels are held past the quarantine")
	}
}

// TestEndedShareKeepsNoFrames: an ended share, held for Quarantine for its
// channel, holds none of the frames its ends kept for a resumed carrier: a
// relay under a steady load held ten minutes of them.
func TestEndedShareKeepsNoFrames(t *testing.T) {
	t.Parallel()
	r := NewRendezvous(testLimits, newClock().now)
	o, err := r.Open(KindShare, ipA, 0)
	if err != nil {
		t.Fatal(err)
	}
	e, _, err := r.ClaimChannel(o.Channel, At{}, ipB)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []*RelayEnd{o.Mailbox.(*RelayEnd), e} {
		e.hop.down.add(Frame{FramePAKE, make([]byte, 64<<10)}) // the party never acked it
	}
	if err := e.Send(context.Background(), Frame{FrameClose, []byte(ReasonCancelled)}); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Mailbox.Recv(context.Background()); err != nil {
		t.Fatal(err)
	}
	b := r.byCh[o.Channel]
	if b == nil || !b.freed {
		t.Fatal("the share is not held as ended for its channel")
	}
	for i := range b.hops {
		if h := b.hops[i].Load(); h != nil {
			t.Errorf("end %d of an ended share holds %d bytes of frames", i, h.down.size())
		}
	}
}

// TestCodeGrowsADigit: past half the pool the codes take a digit more;
// no fixed 999 cap (ErrBusy only at the relay's total of sessions).
func TestCodeGrowsADigit(t *testing.T) {
	t.Parallel()
	r := NewRendezvous(testLimits, newClock().now)
	long := 0
	for i := range 9 { // the 9-channel pool would still hold them all
		o, err := r.Open(KindShare, ip(i), 0)
		if err != nil {
			t.Fatalf("share %d: %v", i, err)
		}
		if o.Channel > 9 {
			long++
		}
		if i < 4 && o.Channel > 9 {
			t.Fatalf("share %d took channel %d before the pool was half full", i, o.Channel)
		}
	}
	if long == 0 {
		t.Fatal("9 shares in a 9-channel pool: no code grew a digit")
	}
}

// TestRelaySessionsCap: the relay's total of sessions, every source
// together, refuses a new open with ErrBusy (F3; the admission cap);
// the sessions it holds are untouched (a claim of one still
// lands), and a session that ends frees its place.
func TestRelaySessionsCap(t *testing.T) {
	t.Parallel()
	lim := testLimits
	lim.Sessions = 3
	clk := newClock()
	r := NewRendezvous(lim, clk.now)
	var first Opened
	for i := range 3 {
		o, err := r.Open(KindPair, ip(i), 0)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = o
		}
	}
	if _, err := r.Open(KindShare, ip(9), 0); !errors.Is(err, ErrBusy) || errors.Is(err, ErrBudget) {
		t.Fatalf("past the relay's total: %v, want ErrBusy (not ErrBudget: a client tries another relay)", err)
	}
	if _, err := r.ClaimSID(first.SID, ip(10)); err != nil {
		t.Fatalf("a claim of a session the relay holds, at the cap: %v, want it served", err)
	}
	clk.add(Unclaimed + time.Second) // the two unclaimed sessions expire
	if _, err := r.Open(KindShare, ip(9), 0); err != nil {
		t.Fatalf("after two sessions ended: %v, want a free place", err)
	}
}

// TestFrameAllowList: a kind the protocol never sends, a frame over its
// size, or a frame out of order ends the session for both ends; every
// frame's bytes count toward the share's cap (F4).
func TestFrameAllowList(t *testing.T) {
	t.Parallel()
	bg := context.Background()
	for name, f := range map[string]Frame{
		"unknown kind":    {"TUNNEL", nil},
		"oversized PAKE":  {FramePAKE, make([]byte, pakeLen+maxAD+1)},
		"REC before PAKE": {FrameWord, nil},
		"CONFIRM first":   {FrameConfirm, make([]byte, 32)},
		"oversized CLOSE": {FrameClose, make([]byte, 17)},
	} {
		r := NewRendezvous(testLimits, newClock().now)
		o, err := r.Open(KindShare, ipA, 0)
		if err != nil {
			t.Fatal(err)
		}
		rv, _, err := r.ClaimChannel(o.Channel, At{}, ipB)
		if err != nil {
			t.Fatal(err)
		}
		if err := rv.Send(bg, f); !errors.Is(err, errFrame) {
			t.Errorf("%s: %v, want errFrame", name, err)
		}
		if _, err := o.Mailbox.Recv(bg); !errors.Is(err, errFrame) {
			t.Errorf("%s: the sender got %v", name, err)
		}
		if r.Len() != 0 {
			t.Errorf("%s: the session outlived the refusal", name)
		}
	}
	lim := testLimits
	lim.Cap = 60
	r := NewRendezvous(lim, newClock().now)
	o, err := r.Open(KindShare, ipA, 0)
	if err != nil {
		t.Fatal(err)
	}
	rv, _, err := r.ClaimChannel(o.Channel, At{}, ipB)
	if err != nil {
		t.Fatal(err)
	}
	if err := rv.Send(bg, Frame{FramePAKE, make([]byte, 33)}); err != nil {
		t.Fatal(err)
	}
	if err := rv.Send(bg, Frame{FrameConfirm, make([]byte, 32)}); !errors.Is(err, ErrBudget) {
		t.Fatalf("a CONFIRM past a 60-byte cap: %v, want ErrBudget", err)
	}
}

// TestSweepPopsOnlyDue: the sweep pops the deadline heap: sessions due at
// different times end in order, the rest stay.
func TestSweepPopsOnlyDue(t *testing.T) {
	t.Parallel()
	clk := newClock()
	r := NewRendezvous(testLimits, clk.now)
	var detach []func()
	for i := range 10 {
		o, err := r.Open(KindPair, ip(i), 0)
		if err != nil {
			t.Fatal(err)
		}
		detach = append(detach, o.Mailbox.(*RelayEnd).Attach())
		clk.add(time.Minute)
	}
	for _, d := range detach {
		d()
	}
	// opened at 0..9 min, each gone at open+10 min (detached just now: abandon at +1 min)
	clk.add(30 * time.Second)
	r.Sweep()
	if n := r.Len(); n != 9 {
		t.Fatalf("%d sessions after the first's deadline, want 9", n)
	}
	if len(r.due) != len(r.bySID) {
		t.Fatalf("heap %d, sessions %d", len(r.due), len(r.bySID))
	}
}

// TestTimerFreesIdleRelay: with no request at all the relay's own timer
// frees an abandoned session (mutant no-timer).
func TestTimerFreesIdleRelay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r := NewRendezvous(testLimits, clk.now)
		if _, err := r.Open(KindPair, ipA, 0); err != nil {
			t.Fatal(err)
		}
		clk.add(Abandon + time.Second)
		for range 50 {
			if r.Len() == 0 {
				return
			}
			sleepIn(100 * time.Millisecond)
		}
		t.Fatal("an abandoned session outlived 5 s of the relay's timer")
	})
}

// TestReliefAfterPeak: once the queued total falls from a peak of at
// least relief to a quarter of it, the relay's timer gives the freed heap
// back to the OS once (the process does not keep its peak), and not again
// within a minute.
func TestReliefAfterPeak(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		lim := testLimits
		lim.Sessions = 2000
		lim.PerHour = 4000
		r := NewRendezvous(lim, clk.now)
		freed := make(chan struct{}, 10)
		r.freeOS = func() { freed <- struct{}{} }
		bg := context.Background()
		for i := 0; i*Window*MaxFrame < relief; i++ {
			s, _ := paired(t, r)
			for range Window {
				if err := s.Send(bg, rec()); err != nil {
					t.Fatal(err)
				}
			}
		}
		select {
		case <-freed:
			t.Fatal("relief at the peak")
		case <-afterIn(1500 * time.Millisecond):
		}
		clk.add(Abandon + time.Second) // every session abandoned: the queues dropped
		select {
		case <-freed:
		case <-afterIn(time.Minute): // the next sweep's; a bound against a hang only (a starved process runs its timers late)
			t.Fatal("no relief after the queued total fell")
		}
		if q := r.Queued(); q != 0 {
			t.Fatalf("%d bytes still queued", q)
		}
		select {
		case <-freed:
			t.Fatal("a second relief without a new peak")
		case <-afterIn(1500 * time.Millisecond):
		}
	})
}

// TestPipeHoldsOneRecordUntilWritten (PIPE): the relay
// holds one record per direction, and the record it is writing to the
// receive stream still counts: the route reads the sender's next frame
// only after that write returned (WindowBounded with Window 1).
func TestPipeHoldsOneRecordUntilWritten(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := NewRendezvous(testLimits, newClock().now)
		s, rv := paired(t, r)
		bg := context.Background()
		if err := s.Send(bg, rec()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := short()
		defer cancel()
		if err := s.Room(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("room with one record held: %v, want it held", err)
		}
		f, err := rv.take(bg, nil, nil) // the route's write starts
		if err != nil {
			t.Fatal(err)
		}
		ctx2, cancel2 := short()
		defer cancel2()
		if err := s.Room(ctx2); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("room while the record is being written: %v, want it held", err)
		}
		if q := r.Queued(); q != int64(MaxFrame) {
			t.Fatalf("queued %d bytes while writing, want one record", q)
		}
		rv.written(int64(len(f.Body))) // the write returned
		if err := s.Room(bg); err != nil {
			t.Fatalf("room after the write: %v", err)
		}
		if q := r.Queued(); q != 0 {
			t.Fatalf("queued %d bytes after the write, want 0", q)
		}
	})
}

// TestNoProgressAbandons (PIPE): a held record not written to the receiver
// for Abandon closes the session though both ends stay attached (a
// receiver that stopped reading); both are told (ProgressBounded, mutant
// no-progress).
func TestNoProgressAbandons(t *testing.T) {
	t.Parallel()
	clk := newClock()
	r := NewRendezvous(testLimits, clk.now)
	s, rv := paired(t, r)
	defer s.Attach()()
	defer rv.Attach()()
	bg := context.Background()
	if err := s.Send(bg, rec()); err != nil {
		t.Fatal(err)
	}
	clk.add(Abandon / 2)
	r.Sweep()
	if r.Len() != 1 {
		t.Fatal("session ended before Abandon")
	}
	clk.add(Abandon/2 + time.Second)
	r.Sweep()
	if n, q := r.Len(), r.Queued(); n != 0 || q != 0 {
		t.Fatalf("after no progress: %d sessions, %d bytes queued", n, q)
	}
	if err := s.Send(bg, rec()); !errors.Is(err, errNoProgress) {
		t.Fatalf("sender after no progress: %v", err)
	}
	if _, err := rv.Recv(bg); !errors.Is(err, errNoProgress) {
		t.Fatalf("receiver after no progress: %v", err)
	}
	if got := endOf(EndFrame(errNoProgress).Body); got != errNoProgress {
		t.Fatalf("END of no progress reads back as %v", got)
	}
}
