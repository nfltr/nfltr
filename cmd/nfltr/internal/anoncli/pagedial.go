// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1/visitor"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/send/xfer"
)

// A receiving browser page's sessions (nf1dial_js.go; here without a
// build tag so its tests run natively in a bubble). A page has two paths
// to the sender's nf1 address: the relay's WebSocket, and a WebRTC data
// channel to the sender (relay client nf1/visitor; the sender's side is
// p2p.BrowserDirect). A session never changes path, so the page moves a
// share by ending its sessions as moved (xfer.ErrMoved: no failure of the
// receive, which opens each again with what it had not written) and
// opening the next ones on the other path:
//
//   - the share starts relayed, once the direct path's SDP exchange is
//     over (within pageSignal), and the direct path forms beside it
//     (no-route when none does: the share stays relayed);
//   - once a session is open on the direct path and the relay's speed
//     has its sample (pageMeasured of the transfer after the first
//     pageBurst bytes, which waited at the relay; within pageSample), the
//     relayed sessions are moved to the direct path (direct-webrtc, or
//     punched when only the relay named the sender's address);
//   - after pageCompare of waiting for the direct path's chunk bytes the
//     page compares the two paths' speeds
//     (the rule of the path choice, one after the other: a share under 64 MiB is one
//     stripe piece and runs one session at a time): the relay takes the
//     share back only when it carried 1.5 times the direct path's bytes a
//     second or more (relay-faster: the direct path is closed);
//   - a direct session that breaks gives the direct path up (direct-lost):
//     it ends as moved, and the sessions after it are relayed.

// A page that sends (InboxSend) differs in four things:
//
//   - its bytes start at once: they run away from the SDP answer, not before it;
//   - its session is not cut. A closed WebSocket still brings all that the
//     browser holds, and until that is through the other end takes no other
//     session: a file that had gone whole then waited for its own bytes, seen
//     by nobody, and for a second session to hear that it had arrived. So the
//     send leaves its relayed session between two chunks (leave), and not when
//     the rest needs less than pageWorth there: a small file ends where it
//     began. Only a relay that lands nothing for pageQuiet is cut;
//   - until the direct path is ready, or known not to come, only what keeps the
//     relay busy is under way there (ahead): it has to land there first, and
//     the direct path's signalling waits behind it on the way to the other end;
//   - the speeds are those at which the other end says it has the bytes
//     (holds): what a page has written may still lie in its browser.

// pageCompare is how long the direct path is measured, from its first
// bytes of the transfer, before its speed is compared with the relay's:
// time a session waited for bytes. While the page saves what it has (a
// browser's download takes it at the disk's pace, seconds at times) it
// reads nothing, which says nothing of the path (as the path choice never
// compares a window its receiver held up).
const pageCompare = 2 * time.Second

// pageSignal bounds the first session's wait for the direct path's SDP
// exchange (start).
const pageSignal = 2 * time.Second

// The sample of the relay's speed, taken before the share moves to the
// direct path. The relay sends a page up to its window ahead (relaycore's
// nf1 WebSocket: 4 MiB), so the transfer's first pageBurst bytes may have
// waited there and say nothing of the route's speed: the sample is the
// pageMeasured after them. A route that has not carried pageBurst within
// pageSample is measured over that time whole.
const (
	pageBurst    = 4 << 20
	pageMeasured = 500 * time.Millisecond
	pageSample   = 2 * time.Second
)

// pageWorth is the relay's time for the rest of a send that a move is worth: a
// new session's round trips, and the wait until the relay's last bytes landed.
const pageWorth = time.Second

// pageQuiet is how long the relay lands nothing of a send before its session is
// cut for the direct path, whatever is under way: as long as the other end
// waits before it lets go of a session that brings nothing (send/xfer
// Receiving.Waiting).
const pageQuiet = 3 * time.Second

// pageChunk is what the other end lands, and tells of, at once (send/xfer's
// chunk).
const pageChunk = 256 << 10

// While the direct path forms, the bytes of a send under way on the relay are
// those of pageTrips times the time that its first chunk took to land, at the
// speed at which they landed so far (which at first counts the round trips more
// than the bytes): at most those of pageAhead, and pageLeast at any speed, a
// chunk that lands and the one behind it.
const (
	pageTrips = 3
	pageAhead = 2 * time.Second
	pageLeast = 2 * pageChunk
)

// spareLife is how long a direct session opened ahead is good for: the other
// end closes one that says nothing for 30 s (catcli recvTransferWait).
const spareLife = 20 * time.Second

// pageDialer opens a page's sessions. Safe for concurrent use.
type pageDialer struct {
	relay     func(context.Context, nfnet.Target, []byte) (nf1Session, error) // the session's first bytes go with its proof
	direct    func(capaddr.Address) *visitor.Direct                           // nil: relayed only
	events    func(nfnet.Event)                                               // the path's changes (nfnet.Config.Events); nil: none
	remaining func() int64                                                    // the bytes still to receive (nil: not known)
	stay      bool                                                            // a test's (pagestay_on.go): no comparison, only a lost direct path goes back

	mu      sync.Mutex
	started bool                      // the first relayed session opened: the direct path was started, or never will be
	d       *visitor.Direct           // the direct path (nil: none)
	gone    bool                      // d was given up (or closed here): every session relayed
	moved   bool                      // the share is on the direct path: every session direct
	offered bool                      // a send's: the direct path is ready, and its next session takes it (leave, dial)
	id      []byte                    // dial's: every session's first bytes
	spare   nf1Session                // the direct session opened before the move, proven, for the first dial after it
	spareAt time.Time                 // when it was
	relayed map[*pageSession]struct{} // the open relayed sessions
	timer   *time.Timer               // the comparison's end
	closed  bool
	cancel  context.CancelFunc // ends the spare's open
	begun   chan struct{}      // closed by transferring
	once    sync.Once

	// The comparison: the relayed start's bytes and time, then the
	// direct path's bytes since the move.
	since      time.Time // transferring's
	relayRate  float64   // bytes a second relayed until the move (0: not measured)
	relayBytes atomic.Int64
	burst      chan struct{} // closed once the relay carried pageBurst
	burstAt    time.Time     // when it did
	directSeen atomic.Int64
	readers    int           // the direct sessions in a Read
	readSince  time.Time     // waited counts to here
	waited     time.Duration // since the direct path's first bytes, with readers > 0

	// A send's (holds): the count it told last, and when.
	sends    bool
	turn     chan struct{} // something changed that leave waits for (one slot)
	told     int64
	landedAt time.Time
	trip     time.Duration // from the start until its first bytes landed (0: none yet)
}

// takesBrowser: a relayed session's answer said its agent takes a
// browser's direct path (nf1/websocket's conn).
type takesBrowser interface{ TakesBrowser() bool }

func (p *pageDialer) emit(path, reason string) {
	if p.events != nil {
		p.events(nfnet.Event{Kind: "path", Path: path, Reason: reason})
	}
}

// dial opens one session to t whose first bytes are id (the same
// for every session of the receive); direct: on the data channel. mode
// off keeps every session relayed (this side is relay only).
func (p *pageDialer) dial(ctx context.Context, t nfnet.Target, mode nfnet.DirectMode, id []byte) (nf1Session, bool, error) {
	for {
		p.mu.Lock()
		p.id = id
		if p.offered && !p.moved && !p.gone { // the relayed session ended before it was left
			p.mu.Unlock()
			p.move()
			p.mu.Lock()
		}
		d, onDirect, spare := p.d, p.moved && !p.gone, p.spare
		p.spare = nil
		if spare != nil && time.Since(p.spareAt) > spareLife {
			defer spare.Reset() //nolint:errcheck
			spare = nil
		}
		p.mu.Unlock()
		if onDirect {
			if spare == nil {
				c, err := d.Open(ctx, id)
				if err == nil {
					spare, err = proven(ctx, c.(nf1Session))
				}
				if ctx.Err() != nil {
					if spare != nil {
						_ = spare.Reset()
					}
					return nil, false, ctx.Err()
				}
				if err != nil { // the path is no use any more: relayed from here
					p.giveUp("")
					continue
				}
			}
			return &pageSession{nf1Session: spare, p: p, direct: true}, true, nil
		}
		c, err := p.relay(ctx, t, id)
		if err != nil {
			return nil, false, err
		}
		s := &pageSession{nf1Session: c, p: p}
		p.mu.Lock()
		if p.moved && !p.gone { // the share moved while this one opened
			p.mu.Unlock()
			_ = c.Reset()
			continue
		}
		if p.relayed == nil {
			p.relayed = map[*pageSession]struct{}{}
		}
		p.relayed[s] = struct{}{}
		first := !p.started
		p.started = true
		p.mu.Unlock()
		if first {
			p.start(ctx, c, t, mode)
		}
		return s, false, nil
	}
}

// start begins the direct path after the first relayed session c, unless
// either side keeps the share on the relay: this one (mode off), or the
// sender, whose answer then names no direct path (told as nfnet's dial
// tells it: a relayed path event, reason off).
func (p *pageDialer) start(ctx context.Context, c nf1Session, t nfnet.Target, mode nfnet.DirectMode) {
	if td, ok := c.(interface{ TakesDirect() bool }); ok && !td.TakesDirect() {
		p.emit(agent.PathRelayed, agent.ReasonOff)
		return
	}
	if tb, ok := c.(takesBrowser); p.direct == nil || mode == nfnet.DirectOff || (ok && !tb.TakesBrowser()) {
		return
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	d := p.direct(t.Address)
	pctx, cancel := context.WithCancel(context.Background())
	p.d, p.cancel = d, cancel
	if p.begun == nil {
		p.begun = make(chan struct{})
	}
	p.mu.Unlock()
	go p.watch(d)
	go p.prepare(pctx, d)
	if p.sends { // its bytes are not in the answer's way
		return
	}
	// The path's signalling crosses the relay, on the sender's one link
	// to it: once the transfer's data fills that link, an SDP answer
	// waits behind it for seconds. So the first session is held until the
	// answer is taken (or the path given up), within pageSignal.
	t0 := time.NewTimer(pageSignal)
	defer t0.Stop()
	select {
	case <-d.Signalled():
	case <-d.Done():
	case <-t0.C:
	case <-ctx.Done():
	}
}

// transferring says the receive took its offer and starts its chunks:
// from here a session that ends as moved is opened again (before, it
// would end the receive), and the relay's speed is measured.
func (p *pageDialer) transferring() {
	p.once.Do(func() {
		p.mu.Lock()
		p.since = time.Now()
		p.relayBytes.Store(0)
		p.burst = make(chan struct{})
		if p.begun == nil {
			p.begun = make(chan struct{})
		}
		close(p.begun)
		p.mu.Unlock()
	})
}

// prepare opens the direct path's first session, the proof that it
// carries one, and moves the share to it.
func (p *pageDialer) prepare(ctx context.Context, d *visitor.Direct) {
	var c nf1Session
	p.mu.Lock()
	id := p.id
	p.mu.Unlock()
	raw, err := d.Open(ctx, id)
	if err == nil {
		c, err = proven(ctx, raw.(nf1Session))
	}
	if err != nil {
		if ctx.Err() == nil {
			p.giveUp("") // no path formed, or its session failed: the path is no use
		}
		return
	}
	// The move waits for the transfer's chunks and the relay's sample.
	p.mu.Lock()
	begun := p.begun
	p.mu.Unlock()
	select {
	case <-begun:
	case <-ctx.Done():
		_ = c.Close()
		return
	}
	p.mu.Lock()
	since, burst := p.since, p.burst
	p.mu.Unlock()
	t := time.NewTimer(time.Until(since.Add(pageSample)))
	defer t.Stop()
	select {
	case <-burst:
		t.Reset(pageMeasured)
		select {
		case <-t.C:
		case <-ctx.Done():
			_ = c.Close()
			return
		}
	case <-t.C:
	case <-ctx.Done():
		_ = c.Close()
		return
	}
	p.mu.Lock()
	// A share about to end stays where it is (finished-early): a move
	// would only cut its last session.
	if p.closed || p.gone || (p.remaining != nil && p.remaining() <= 0) {
		p.mu.Unlock()
		_ = c.Close()
		return
	}
	p.spare, p.spareAt, p.offered = c, time.Now(), p.sends
	p.mu.Unlock()
	p.turned()
	if !p.sends {
		p.move()
		return
	}
	for {
		p.mu.Lock()
		over := p.moved || p.closed || p.gone || (p.remaining != nil && p.remaining() <= 0)
		quiet, most := time.Since(p.landedAt), pageQuiet
		if rate := p.landRate(); rate > 0 { // a slow relay lands a chunk at a time
			most = max(most, time.Duration(2*pageChunk/rate*float64(time.Second)))
		}
		p.mu.Unlock()
		if over {
			return
		}
		if quiet >= most {
			p.move()
			return
		}
		t.Reset(most - quiet)
		select {
		case <-t.C:
		case <-ctx.Done():
			return
		}
	}
}

// leave is whether the send ends its relayed session here, between two chunks,
// for the direct path, with left bytes to go on it (push.Delivery.Leave). While
// that path forms it holds the next chunk back until the relay landed enough
// (ahead), or the session is over. A page has one session at once, so one
// call.
func (p *pageDialer) leave(left int64, over <-chan struct{}) bool {
	for {
		p.mu.Lock()
		rate := p.landRate()
		forms := p.d != nil && !p.offered && !p.moved && !p.gone
		stay := !p.offered || p.moved || p.gone || rate > 0 && float64(left) < rate*pageWorth.Seconds()
		p.mu.Unlock()
		if !forms || float64(p.remaining()-left) < p.ahead(rate) {
			return !stay && p.move()
		}
		select {
		case <-p.turn:
		case <-over:
			return false
		}
	}
}

// ahead is the most of a send's bytes under way on the relay while the direct
// path forms, at rate.
func (p *pageDialer) ahead(rate float64) float64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return max(pageLeast, rate*min(pageTrips*p.trip, pageAhead).Seconds())
}

// turned wakes leave.
func (p *pageDialer) turned() {
	select {
	case p.turn <- struct{}{}:
	default:
	}
}

// landRate is the bytes a second that the relay landed of a send so far (0:
// none yet). p.mu held.
func (p *pageDialer) landRate() float64 {
	if d := p.landedAt.Sub(p.burstAt); !p.burstAt.IsZero() && d > 0 {
		return float64(p.relayBytes.Load()-pageBurst) / d.Seconds()
	} else if d := p.landedAt.Sub(p.since); d > 0 {
		return float64(p.relayBytes.Load()) / d.Seconds()
	}
	return 0
}

// move puts the share on the direct path, once, and cuts what is open on the
// relay; false: it moved already, or the path is gone.
func (p *pageDialer) move() bool {
	p.mu.Lock()
	if p.moved || p.gone || p.closed {
		p.mu.Unlock()
		return false
	}
	p.moved = true
	if p.sends {
		p.relayRate = p.landRate()
	} else if p.burstAt.IsZero() {
		p.relayRate = float64(p.relayBytes.Load()) / time.Since(p.since).Seconds()
	} else {
		p.relayRate = float64(p.relayBytes.Load()-pageBurst) / time.Since(p.burstAt).Seconds()
	}
	p.directSeen.Store(0)
	d, cut := p.d, p.relayed
	p.relayed = nil
	p.mu.Unlock()
	if d.ToHost() {
		p.emit(agent.PathDirect, ReasonDirectWebRTC)
	} else {
		p.emit(agent.PathPunched, "")
	}
	for s := range cut {
		s.move()
	}
	return true
}

// watch gives the direct path up when it ended by itself.
func (p *pageDialer) watch(d *visitor.Direct) {
	<-d.Done()
	p.giveUp("")
}

// giveUp ends the share's use of the direct path, once: every session
// after it is relayed. It tells why: reason, or for "" direct-lost after
// the path carried the share, no-route when it never formed.
func (p *pageDialer) giveUp(reason string) {
	p.mu.Lock()
	if p.gone {
		p.mu.Unlock()
		return
	}
	p.gone = true
	d, moved := p.d, p.moved
	if p.timer != nil {
		p.timer.Stop()
	}
	over := p.closed || (p.remaining != nil && p.remaining() <= 0)
	p.mu.Unlock()
	p.turned()
	if reason == "" {
		reason = agent.ReasonNoAnswer
		if moved {
			reason = agent.ReasonDirectLost
		}
	}
	if !over { // a path that ends with the share (every byte in: the sender closes its end) is not lost
		p.emit(agent.PathRelayed, reason)
	}
	_ = d.Close() // its sessions end as moved; the receive opens them again relayed
}

// count takes n bytes a session read for the comparison: the relay's
// sample starts after its first pageBurst, the direct path's time at its
// first bytes.
func (p *pageDialer) count(direct bool, n int64) {
	if direct {
		if p.directSeen.Add(n) == n {
			p.mu.Lock()
			if p.timer == nil && p.moved && !p.gone && !p.stay {
				p.waited, p.readSince = 0, time.Now()
				p.timer = time.AfterFunc(pageCompare, p.compare)
			}
			p.mu.Unlock()
		}
		return
	}
	if was := p.relayBytes.Add(n) - n; was < pageBurst && was+n >= pageBurst {
		p.mu.Lock()
		if p.burst != nil && p.burstAt.IsZero() {
			p.burstAt = time.Now()
			p.relayBytes.Store(pageBurst) // the sample counts from here
			close(p.burst)
		}
		p.mu.Unlock()
	}
}

// sending says that this page sends; before its first dial.
func (p *pageDialer) sending() { p.sends, p.turn = true, make(chan struct{}, 1) }

// holds takes held, the bytes that the other end has of a send, for the
// comparison: each count is that of the path the send is on then.
func (p *pageDialer) holds(held int64) {
	p.mu.Lock()
	first := p.landedAt.IsZero()
	n := held - p.told
	p.told, p.landedAt = held, time.Now()
	if first { // what it had before this run
		p.since = p.landedAt
	} else if n > 0 && p.trip == 0 {
		p.trip = p.landedAt.Sub(p.since)
	}
	direct := p.moved && !p.gone
	p.mu.Unlock()
	defer p.turned()
	if first || n <= 0 {
		return
	}
	p.count(direct, n)
	p.mu.Lock()
	if direct && p.readers == 0 { // from here on it waits for nothing but the path
		p.reading(1)
	}
	p.mu.Unlock()
}

// reading counts a direct session into (1) or out of (-1) a Read, and the
// time until now as waited if one was in a Read. p.mu held.
func (p *pageDialer) reading(d int) {
	now := time.Now()
	if p.readers > 0 {
		p.waited += now.Sub(p.readSince)
	}
	p.readSince = now
	p.readers += d
}

// compare ends the comparison (the rule of the path choice, the receiver's) once the
// page waited pageCompare for the direct path: the relay takes the share
// back only when it carried 1.5 times the direct path's bytes a second or
// more.
func (p *pageDialer) compare() {
	p.mu.Lock()
	p.reading(0)
	if left := pageCompare - p.waited; left > 0 && !p.gone {
		p.timer.Reset(max(left, 50*time.Millisecond))
		p.mu.Unlock()
		return
	}
	direct := float64(p.directSeen.Load()) / p.waited.Seconds()
	faster := p.relayRate > 0 && p.relayRate >= 1.5*direct
	p.mu.Unlock()
	if faster {
		p.giveUp(agent.ReasonRelayFaster)
	}
}

// Close ends the direct path and the comparison; open sessions keep to
// their owner.
func (p *pageDialer) Close() error {
	p.mu.Lock()
	p.closed, p.gone = true, true
	d, spare, cancel := p.d, p.spare, p.cancel
	p.spare = nil
	if p.timer != nil {
		p.timer.Stop()
	}
	p.mu.Unlock()
	p.turned()
	if cancel != nil {
		cancel()
	}
	if spare != nil {
		_ = spare.Reset()
	}
	if d != nil {
		_ = d.Close()
	}
	return nil
}

// proven is a direct session, opened with its transfer id, whose first
// bytes arrived (the sender's offer, its answer to the id): its path carried a session both
// ways. The receive never opens a session again whose opening exchange
// failed, so one is handed to it only proven; a path that dies before is
// the dialer's to give up, and the session is opened relayed instead.
func proven(ctx context.Context, c nf1Session) (nf1Session, error) {
	stop := context.AfterFunc(ctx, func() { _ = c.Reset() })
	defer stop()
	b := make([]byte, 1)
	n, err := c.Read(b)
	if n == 0 {
		err = cmp.Or(err, io.ErrNoProgress)
	}
	if err != nil {
		_ = c.Reset()
		return nil, err
	}
	return &provenSession{nf1Session: c, first: true, first0: b[0]}, nil
}

// provenSession reads proven's byte again, then the session.
type provenSession struct {
	nf1Session
	first  bool // the byte is still to read
	first0 byte
}

func (s *provenSession) Read(b []byte) (int, error) {
	if s.first && len(b) > 0 {
		s.first = false
		b[0] = s.first0
		return 1, nil
	}
	return s.nf1Session.Read(b)
}

// pageSession is one session of a page's receive: its bytes counted for
// the comparison, and its end told as moved when its path, not the
// transfer, ended it.
type pageSession struct {
	nf1Session
	p      *pageDialer
	direct bool
	moving atomic.Bool // the page cut it to move the share
	closed atomic.Bool // the receive closed or reset it
}

// move cuts a relayed session so that the receive opens it again direct.
func (s *pageSession) move() {
	s.moving.Store(true)
	_ = s.nf1Session.Reset()
}

// Read reads the session, its bytes counted for the comparison.
func (s *pageSession) Read(b []byte) (int, error) {
	measured := !s.p.sends
	if s.direct && measured {
		s.p.mu.Lock()
		s.p.reading(1)
		s.p.mu.Unlock()
	}
	n, err := s.nf1Session.Read(b)
	if s.direct && measured {
		s.p.mu.Lock()
		s.p.reading(-1)
		s.p.mu.Unlock()
	}
	if n > 0 && measured {
		s.p.count(s.direct, int64(n))
	}
	// The peer's clean end stays one (the transfer's last session ends
	// so): the session's TLS reads it as io.EOF itself. A browser's
	// transport that closed under it reads as an error that only wraps
	// io.EOF (jsconn.CloseError): a cut.
	if err == nil || err == io.EOF { //nolint:errorlint // the bare value, see above
		return n, err
	}
	return n, s.pathErr(err)
}

// Write writes the session: on a path that died while the session waited
// (a browser's channel still hands out what it took before its close, so
// the receive's first sign is its own write) the error is the path's too.
func (s *pageSession) Write(b []byte) (int, error) {
	n, err := s.nf1Session.Write(b)
	if err != nil {
		err = s.pathErr(err)
	}
	return n, err
}

// pathErr is a session's error as the receive is to take it. A relayed
// session the page cut to move the share, and a direct one that broke
// (its channel or the connection closed: the direct path is given up),
// end in xfer.ErrMoved: the receive opens the session again, on the path
// the share is on now.
func (s *pageSession) pathErr(err error) error {
	switch {
	case s.closed.Load():
		return err
	case s.direct:
		s.p.giveUp("")
	case !s.moving.Load():
		return err
	}
	return fmt.Errorf("%w: %v", xfer.ErrMoved, err) // %v: an error that wraps io.EOF would read as a short session
}

func (s *pageSession) forget() {
	s.closed.Store(true)
	if !s.direct {
		s.p.mu.Lock()
		delete(s.p.relayed, s)
		s.p.mu.Unlock()
	}
}

// Close is the session's clean end (the receive's, after its answer).
func (s *pageSession) Close() error {
	s.forget()
	return s.nf1Session.Close()
}

// Reset cuts the session (the receive's: a failed, slow or stopped one).
func (s *pageSession) Reset() error {
	s.forget()
	return s.nf1Session.Reset()
}
