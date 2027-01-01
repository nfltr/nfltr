// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
)

// The hop's resume (spec/CarrierResume.tla; XMPP stream management's
// resumption, XEP-0198, on the party-relay hop): to a relay that drains
// carriers (Rendezvous.Drain, open's and claim's "drain") a party's
// carrier request says ResumeHeader. On that carrier both sides keep every
// frame they write (not a NOTICE, not END) until the other side's ACK
// (the frames it read, cumulative) covers it, and each starts the carrier
// with FROM(b): the frames after the b-th follow, the first of them
// possibly ones the reader has, which it skips. A carrier cut with frames
// in flight either way (a silence bound, a network gone) then loses none:
// a raw mailbox consumer, without the record layer's resend, gets each
// frame once, in order. A WebSocket's two sides agree on it by the
// subprotocol (WSProtoResume). A chained carrier's far side is the code's
// relay: the claim asks (Claim.Resume), the party's relay passes the ask on
// and the code's relay says yes in the claim's answer
// (spec/AnonChain/ChainClaim.tla). A carrier without it (a relay that does
// not drain, or from before one of these) is as before: a cut loses what
// was in it, and the Conn resends.

// ResumeHeader is the carrier request's header asking for the hop's
// resume ("1").
const ResumeHeader = "Carrier-Resume"

const (
	// hopAckEvery: a reader ACKs after this many frames, and at its pings.
	hopAckEvery = 16
	// hopAckBytes: or after this many bytes, whichever comes first (the
	// ACK is cumulative, the frames read: how often it is sent is the
	// reader's own; a relay still charges an older reader's 16 frames).
	hopAckBytes = 256 << 10
	// hopKeep: the bytes a writer keeps unacked at most: what a carrier
	// holds in flight (its receive window, quicMaxWindow at most: 16 MiB,
	// quic.go, which js does not build) and the reader's ACK interval,
	// twice; past it the oldest go, and a cut then ends the share
	// (errHopGap): never a silent loss.
	hopKeep = 16<<20 + 2*hopAckEvery*MaxFrame
)

// errHopGap: a carrier's FROM named frames the reader never read (the
// writer had dropped them past hopKeep): the share ends.
var errHopGap = errors.New("frames were lost when the connection to the relay was cut; ask the sender to share again")

// resumeKey marks a mailbox's context: its carrier requests say
// ResumeHeader (carrierRequest).
type resumeKey struct{}

func resumeOn(ctx context.Context) bool {
	on, _ := ctx.Value(resumeKey{}).(bool)
	return on
}

// askedKey holds the *atomic.Bool a dial (DialUpgrade, DialWebSocket) sets:
// the carrier it opened asked for the hop's resume, so the relay does it if
// it drains. A Client's Dial that opens its carrier another way leaves it.
type askedKey struct{}

func asked(ctx context.Context, on bool) {
	if a, ok := ctx.Value(askedKey{}).(*atomic.Bool); ok {
		a.Store(on)
	}
}

// hopNotice is the NOTICE ACK or FROM with v.
func hopNotice(n Notice, v uint64) Frame {
	b := make([]byte, 9)
	b[0] = byte(n)
	binary.BigEndian.PutUint64(b[1:], v)
	return Frame{Kind: FrameNotice, Body: b}
}

// hopValue is a NOTICE ACK's or FROM's notice and value (ok: one).
func hopValue(f Frame) (n Notice, v uint64, ok bool) {
	if f.Kind != FrameNotice || len(f.Body) != 9 || Notice(f.Body[0]) != NoticeAck && Notice(f.Body[0]) != NoticeFrom {
		return 0, 0, false
	}
	return Notice(f.Body[0]), binary.BigEndian.Uint64(f.Body[1:]), true
}

// relayHop is a relay end's side of the hop's resume: the frames written
// down, kept until the party's ACK; the frames read up into the box.
type relayHop struct {
	down hopOut
	upN  atomic.Uint64
	// The two-way wait (spec/CarrierWindow.tla Jam, Relief; hopJam):
	// held counts this end's readers holding a frame the box has no room
	// for (the party's ACKs behind it stay unread), waiter is its writer
	// waiting for the party's ACK (keepRoom).
	held   atomic.Int32
	waiter atomic.Pointer[carrierHop]
}

// hopJam ends a wait no frame can end (spec/CarrierWindow.tla Relief):
// both ends' writers wait for their party's ACK (keepRoom) while both
// ends' readers hold a frame the box has no room for, so each ACK sits in
// its party's stream behind that frame, and each box waits for the other
// end's writer. One writer is told to end its carrier after what it wrote
// (relief): its party reads that, opens the next carrier and starts it
// with its ACK, ahead of any frame. Called at each of the four waits'
// start; the one that completes the ring sees the other three.
func (b *box) hopJam() {
	var tell *carrierHop
	for i := range b.hops {
		h := b.hops[i].Load()
		if h == nil || h.held.Load() == 0 {
			return
		}
		w := h.waiter.Load()
		if w == nil {
			return
		}
		if tell == nil {
			tell = w
		}
	}
	if tell != nil {
		select {
		case tell.relief <- struct{}{}:
		default:
		}
	}
}

// hopOut is what a side wrote on its carriers, kept until the other
// side's ACK (spec/CarrierResume.tla base, acc).
type hopOut struct {
	mu   sync.Mutex
	base uint64        // the frames before q[0]: acked, or dropped past hopKeep
	q    []Frame       // the frames kept, in the order written
	n    int           // q's bytes
	free chan struct{} // an ACK freed some (freeCh)
}

// size is the kept frames' bytes.
func (h *hopOut) size() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.n
}

// freed is signalled when an ACK frees kept frames (keepRoom waits on it),
// one read before the wait included.
func (h *hopOut) freed() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.freeCh()
}

// freeCh is free, made on first use by the wait or the ACK, whichever is
// first; mu held.
func (h *hopOut) freeCh() chan struct{} {
	if h.free == nil {
		h.free = make(chan struct{}, 1)
	}
	return h.free
}

// add keeps f, the next frame written (Accept).
func (h *hopOut) add(f Frame) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.q = append(h.q, f)
	h.n += len(f.Body)
	for h.n > hopKeep && len(h.q) > 1 {
		h.pop()
	}
}

// ack forgets the frames the other side read: v of them (TakeAck); true:
// it freed some.
func (h *hopOut) ack(v uint64) (popped bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for h.base < v && len(h.q) > 0 {
		h.pop()
		popped = true
	}
	if popped {
		select {
		case h.freeCh() <- struct{}{}:
		default:
		}
	}
	return popped
}

func (h *hopOut) pop() {
	h.n -= len(h.q[0].Body)
	h.q[0] = Frame{}
	h.q = h.q[1:]
	h.base++
}

// resend is a new carrier's FROM and the frames to write after it
// (Reopen).
func (h *hopOut) resend() (uint64, []Frame) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.base, slices.Clone(h.q)
}

// keep keeps f for the relay's ACK if c is still the current carrier
// (false: it is not, f is not kept: the caller takes the next). Under cmu,
// so a frame is kept before run takes the next carrier's resend (set nil
// comes first) or after (it is written on the next one).
func (m *HTTPMailbox) keep(c *clientCarrier, f Frame) bool {
	m.cmu.Lock()
	defer m.cmu.Unlock()
	if m.cur != c {
		return false
	}
	m.hout.add(Frame{Kind: f.Kind, Body: slices.Clone(f.Body)}) // the caller may reuse its buffer
	return true
}

// resend writes a resumed carrier's FROM, the ACK of what this side took
// on the carriers before, and what the relay has not acked, then makes c
// the current carrier, so no Send writes on it before (run, while it
// reads c: the relay's resend may fill c's window down before it reads
// this one); c broken, it is killed. The ACK leads the frames: one sent
// on the carrier before may have died with it, or sat behind frames the
// relay could not take, and a relay whose keep is full writes no more
// until it reads one (spec/CarrierWindow.tla Reopened).
func (m *HTTPMailbox) resend(c *clientCarrier) {
	from, fs := m.hout.resend()
	c.wmu.Lock()
	err := WriteFrame(c.w, hopNotice(NoticeFrom, from))
	if v := m.hin.Load(); err == nil && v > 0 {
		err = WriteFrame(c.w, hopNotice(NoticeAck, v))
		m.hsent.Store(v)
	}
	for _, f := range fs {
		if err == nil {
			err = WriteFrame(c.w, f)
		}
	}
	if err == nil {
		err = c.w.Flush()
	}
	c.wmu.Unlock()
	if err != nil {
		c.kill()
		return
	}
	m.cmu.Lock()
	defer m.cmu.Unlock()
	select {
	case <-c.dead: // run is past it
		return
	default:
	}
	m.cur = c
	close(m.upd)
	m.upd = make(chan struct{})
}

// took counts a frame of resumed carrier c that the consumer (or the
// backlog) took, never one dropped with c, which the relay then resends
// (spec/CarrierResume.tla Take, mutant count-at-read), n its bytes; every
// hopAckEvery frames or hopAckBytes it asks c's pinger for an ACK.
func (m *HTTPMailbox) took(c *clientCarrier, n int) {
	if !c.resume {
		return
	}
	if m.hin.Add(1)-m.hsent.Load() >= hopAckEvery || m.hbytes.Add(int64(n)) >= hopAckBytes {
		m.hbytes.Store(0)
		select {
		case m.ackc <- struct{}{}:
		default:
		}
	}
}

// hopRead takes a resumed carrier's NOTICE: the relay's ACK, or its FROM
// (first: the resent frames this side has are skipped; one it never read
// is a gap, the share's end); a ping is nothing.
func (m *HTTPMailbox) hopRead(c *clientCarrier, f Frame) error {
	n, v, ok := hopValue(f)
	switch {
	case !ok:
		return nil
	case n == NoticeAck:
		m.hout.ack(v)
		return nil
	case c.from:
		return fmt.Errorf("%w: a second FROM", ErrFrame)
	}
	c.from = true
	have := m.hin.Load()
	if v > have {
		return errHopGap
	}
	c.skip = have - v
	return nil
}
