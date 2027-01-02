// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/proto/wire/carriage"
	"github.com/nfltr/nfltr/relay/proto/wire/tlsbatch"
)

// The relay's side of the carrier:
// one connection per party, HTTP/1.1 Upgrade to a raw stream of frames
// both ways; the relay's HTTP route finds the end (Rendezvous.End) and
// calls ServeCarrier.

// CarrierProto is the carrier's Upgrade token; the carrier is versioned
// by it (another is refused with notice update, before the switch).
const CarrierProto = "nfltr-share/1"

// PingEvery is how often the relay writes a NOTICE ping on a carrier with
// nothing else to write, and a party's carrier writes one up (Client,
// whatever else it writes). Each side takes a carrier silent for 3 pings
// as broken: Client reopens it; the relay closes it, and
// the end, detached, closes the share after Abandon (a
// relay's ping only proves its own socket buffer took it, so the relay
// bounds its reads, not its writes).
const PingEvery = 15 * time.Second

// NotsentLowat is what a carrier's socket holds unsent before a write
// blocks (set on each carrier socket, the relay's and the client's): a
// stalled receiver costs the relay this, its window, and the one record
// it holds; a client's pool carrier recovering a loss holds back this
// many records, not its autotuned send buffer, while the others go on.
const NotsentLowat = 128 << 10

// errStreamBroke is a carrier cut inside a frame.
var errStreamBroke = errors.New("the connection broke inside a frame; nothing after the last whole frame arrived; ask the sender to share again")

// errSuperseded ends a carrier when its end attached a newer one (the
// party reconnected while the relay still held the old connection).
var errSuperseded = errors.New("anonshare: a newer carrier took this end")

// errDrained is the party's DRAIN notice: its last frame on this carrier,
// which the relay closes after the frame it is writing (the party reads
// it to that end, then takes its new carrier: spec/CarrierDrain.tla).
var errDrained = errors.New("anonshare: the party drained this carrier")

// ServeCarrier is GET carrier with Upgrade CarrierProto: it switches the
// connection to a raw stream, reads the party's frames into e (a record's
// body only once the box has room: RelayEnd.Room; a full box stops the
// read and TCP stops the sender) and writes e's frames to it, each held
// until its write returned (PIPE), a ping when idle, END last. The carrier
// keeps the end attached while it lasts; a newer one on the same end ends
// it. A refusal before the switch is JSON {notice, error}: no Upgrade at
// all (stripped: a proxy dropped it), another carrier version (update),
// then an end the token does not name (e nil: used or wrong).
func ServeCarrier(w http.ResponseWriter, r *http.Request, e *RelayEnd) {
	ws, ok := upgradeOK(w, r)
	switch {
	case !ok:
	case e == nil:
		WriteError(w, ErrUsedOrWrong)
	case ws:
		serveWebSocket(w, r, e, nil)
	default:
		serveUpgrade(w, r, e, nil)
	}
}

// upgradeOK checks that r asks for a carrier of this version, refusing it
// else (ok false); ws: a WebSocket.
func upgradeOK(w http.ResponseWriter, r *http.Request) (ws, ok bool) {
	if r.Header.Get("Upgrade") == "" { // every client sends one: a proxy dropped it (hop-by-hop)
		WriteError(w, errUpgradeStripped)
		return false, false
	}
	ws = strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
	if ws && !headerHas(r.Header, "Sec-WebSocket-Protocol", WSProto) ||
		!ws && (!strings.EqualFold(r.Header.Get("Upgrade"), CarrierProto) || !headerHas(r.Header, "Connection", "upgrade")) {
		WriteError(w, ErrUpdate)
		return false, false
	}
	return ws, true
}

// serveUpgrade is ServeCarrier for an HTTP/1.1 Upgrade; first (nil: none)
// goes down before the carrier's own frames.
func serveUpgrade(w http.ResponseWriter, r *http.Request, e *RelayEnd, first *Frame) {
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		WriteError(w, errNoCarrier)
		return
	}
	limitUnsent(conn)
	conn = tlsbatch.Batched(conn) // its Close waits for no peer
	defer conn.Close()
	_ = conn.SetDeadline(time.Time{}) // the server's timeouts are for requests
	open := func() (net.Conn, io.Reader, bool) {
		_, err := brw.WriteString(switched)
		return conn, brw.Reader, err == nil && brw.Flush() == nil
	}
	opt := carrierOpt{first: first, race: r.Header.Get(RaceHeader), takeover: strings.EqualFold(r.Header.Get(DrainHeader), drainTakeover),
		resume: e.r.Drain && r.Header.Get(ResumeHeader) == "1",
		keep:   keepChargeOf(r.Context(), e.r.quicNow(), e.r.tune),
		sel:    e.r.Drain && r.Header.Get(SelectHeader) == "1",
		lost: func() {
			_, _ = brw.WriteString("HTTP/1.1 409 Conflict\r\n" + RaceHeader + ": lost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			_ = brw.Flush()
		}}
	serveCarrier(e, open, opt)
}

// The carrier request's relay-driven drain (spec/CarrierDrain.tla; a
// relay that answers open and claim with "drain"): RaceHeader names a
// carrier race (a party's QUIC and HTTPS stream requests of one dial):
// the relay switches the first and answers the other 409 with RaceHeader
// "lost"; DrainHeader "takeover" asks for the end while the party's
// current carrier flows: the relay answers, serves that carrier both ways
// to the party's DRAIN, closes it after the frame it is writing, and only
// then serves the new one; a new carrier gone before that leaves the old
// one served as it was.
const (
	RaceHeader    = "Carrier-Race"
	DrainHeader   = "Carrier-Drain"
	drainTakeover = "takeover"
)

// carrierOpt is a carrier request's race and takeover (lost answers a
// request that lost its race).
type carrierOpt struct {
	race     string
	takeover bool
	resume   bool        // the hop's resume (resume.go): asked, and this relay drains
	sel      bool        // Select (SelectHeader): asked, and this relay drains; it measures the path (watchCarrier)
	keep     *keepCharge // a QUIC carrier's keep charged to its grant (budget.go keepFree; nil: none)
	lost     func()
	first    *Frame // written before anything else: a claim's answer (claim.go)
}

// carrierHop is a resumed carrier's (resume.go): wake asks serveDown for
// an ACK of what serveUp read.
type carrierHop struct {
	wake   chan struct{}
	keep   *keepCharge   // the keep's charge (QUIC; nil: none)
	relief chan struct{} // hopJam tells this carrier's writer, waiting in keepRoom, to end the carrier
}

// switched is the relay's answer to a carrier request: frames follow.
const switched = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + CarrierProto + "\r\n\r\n"

// errUpgradeStripped is a carrier request that reached the relay without
// its Upgrade header: a proxy between the party and the relay removed it.
var errUpgradeStripped = errors.New("a proxy between this device and the relay removed the connection upgrade a share needs; use another network (or ask its admin to pass WebSocket to the relay), then share again")

// ServeStream is ServeCarrier on a stream another relay forwarded from
// the party's own relay (core/relaychain), which checked the Upgrade: the
// 101, then the carrier as ServeCarrier's (no race or takeover: those are
// the entry's own carrier's); it closes conn at the end. resume: the party
// asked for the hop's resume, and that relay passed it on.
// For a claim's carrier (ForwardClaim) the entry answered the party itself
// and takes the 101 off the stream (TakeSwitch).
func ServeStream(conn net.Conn, e *RelayEnd, resume bool) {
	defer conn.Close()
	opt := carrierOpt{resume: resume && e.r.Drain}
	if opt.resume {
		opt.keep = keepChargeOf(context.Background(), e.r.quicNow(), e.r.tune)
	}
	serveCarrier(e, func() (net.Conn, io.Reader, bool) {
		_, err := io.WriteString(conn, switched)
		return conn, conn, err == nil
	}, opt)
}

// TakeSwitch reads the 101 a ServeStream began stream with.
func TakeSwitch(stream io.Reader) error {
	b := make([]byte, len(switched))
	if _, err := io.ReadFull(stream, b); err != nil {
		return err
	}
	if string(b) != switched {
		return errNoCarrier
	}
	return nil
}

// errNoCarrier is a relay route that cannot hand over its connection.
var errNoCarrier = errors.New("this relay cannot switch the connection to a share stream (a proxy in front of it?); check the relay address")

func headerHas(h http.Header, key, token string) bool {
	for _, v := range h.Values(key) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// carrierHold is an end's current carrier: stop ends it, done closes when
// it has; race is its request's race (RaceHeader).
type carrierHold struct {
	stop func()
	done chan struct{}
	race string
}

// serveCarrier runs one carrier until it ends: the party left (a read or
// write error), the session ended (END written), a refusal (END with its
// notice), or a newer carrier took the end.
// open switches the connection (the 101) once this carrier holds the end,
// so a party that saw it switch is the end's newest carrier; false: the
// party is gone.
func serveCarrier(e *RelayEnd, open func() (net.Conn, io.Reader, bool), opt carrierOpt) {
	defer opt.keep.done() // on every path: a TCP carrier's own grant leaves the pool (TestTCPCarrierGrantGivenBack)
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	var cmu sync.Mutex
	var conn net.Conn // set once open switched
	me := &carrierHold{stop: func() {
		cancel(errSuperseded)
		cmu.Lock()
		if conn != nil {
			_ = conn.Close()
		}
		cmu.Unlock()
	}, done: make(chan struct{}), race: opt.race}
	defer close(me.done)
	var (
		c        net.Conn
		rd       io.Reader
		peekDone chan struct{} // a takeover's first read of the new carrier ended (peekErr)
		peekErr  error
		ok       bool
	)
	old, lost := e.claim(me, opt.takeover)
	if lost {
		if opt.lost != nil {
			opt.lost()
		}
		return
	}
	switch {
	case opt.takeover && old != nil: // the 101 while old is served, me the end's once old ended
		if c, rd, peekDone, ok = handoff(e, me, old, open, &peekErr); !ok {
			return
		}
	case old != nil:
		old.stop() // superseded: this newer carrier takes the end
		<-old.done // its held frame released before this one takes the next
	}
	defer e.carrierDone(me)
	defer e.Attach()()
	if c == nil {
		if c, rd, ok = open(); !ok {
			return
		}
	}
	defer c.Close()
	cmu.Lock()
	conn = c
	cmu.Unlock()
	if ctx.Err() != nil { // a newer carrier took the end during the switch
		return
	}
	if opt.first != nil && writeHop(c, *opt.first) != nil {
		return // the claimer asks again with its claim's id
	}
	ctx, stop := context.WithTimeout(ctx, Unclaimed+claimedLife)
	defer stop()
	var dmu sync.Mutex
	lingering := false
	alive := func() { // the read deadline: carrierSilence from now, until the linger sets its own
		dmu.Lock()
		if !lingering {
			_ = c.SetReadDeadline(time.Now().Add(e.r.tune.carrierSilence()))
		}
		dmu.Unlock()
	}
	var hop *carrierHop
	if opt.resume {
		hop = &carrierHop{wake: make(chan struct{}, 1), keep: opt.keep, relief: make(chan struct{}, 1)}
	}
	var sel *carrierSel
	if opt.sel {
		var wake chan struct{}
		if hop != nil {
			wake = hop.wake
		}
		sel = watchCarrier(ctx, c, wake, e.r.tune)
	}
	up := make(chan struct{})
	go func() {
		defer close(up)
		if peekDone != nil { // the takeover's read of the first byte: then this reader's
			<-peekDone
		}
		cancel(serveUp(ctx, rd, e, alive, hop))
	}()
	if how := serveDown(ctx, c, e, me, hop, sel); how != downCut {
		cancel(nil) // the reader stops at once
		dmu.Lock()
		lingering = true
		dmu.Unlock()
		lingerClose(c, rd, up)
		return
	}
	cancel(nil)   // the reader stops: in a wait for room,
	_ = c.Close() // or in a read
	<-up
}

// handoff takes the end from old for me, a takeover's carrier
// (spec/CarrierDrain.tla Accept, RRead, Die): me switches while old is
// served both ways, and once old ended (the party's DRAIN read, the frame
// being written finished) me holds the end; me gone first (its first read
// failed: the party never had the answer), old goes on and ok is false.
// Bounded by Abandon: then old is ended as a newer carrier would end it.
func handoff(e *RelayEnd, me, old *carrierHold, open func() (net.Conn, io.Reader, bool), peekErr *error) (c net.Conn, rd io.Reader, peekDone chan struct{}, ok bool) {
	c, rd, ok = open()
	if !ok {
		return nil, nil, nil, false
	}
	peekDone = make(chan struct{})
	if br, isBuf := rd.(*bufio.Reader); isBuf {
		go func() {
			defer close(peekDone)
			_, *peekErr = br.Peek(1)
		}()
	} else {
		close(peekDone)
	}
	t := time.NewTimer(Abandon)
	defer t.Stop()
	select {
	case <-old.done:
	case <-peekDone:
		if *peekErr != nil {
			_ = c.Close()
			return nil, nil, nil, false
		}
		select { // the party wrote on me: old ends at its DRAIN
		case <-old.done:
		case <-t.C:
			old.stop()
			<-old.done
		}
	case <-t.C:
		old.stop() // Abandon passed: as a newer carrier ends it
		<-old.done
	}
	if prev := e.carrier(me); prev != nil && prev != old {
		prev.stop()
		<-prev.done
	}
	return c, rd, peekDone, true
}

// lingerTime bounds lingerClose's reads.
const lingerTime = 2 * time.Second

// lingerClose ends a carrier after its END or for a relief: FIN, then what the party still
// sends is read and dropped until it closes or lingerTime passes; a close
// with unread input would reset the connection, and the party could lose
// the END (net/http's closeWriteAndWait does the same).
func lingerClose(conn net.Conn, rd io.Reader, up <-chan struct{}) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(lingerTime))
	<-up // the session ended: the reader returns at its next frame
	_, _ = io.Copy(io.Discard, rd)
	_ = conn.Close()
}

// serveUp reads the party's frames into e until the carrier ends: io.EOF
// (the party closed), errStreamBroke (cut inside a frame, or silent for
// carrierSilence: alive restarts that bound before each frame and at
// every read that got bytes), a refusal (ErrFrame, the box's), or ctx's
// end. The party's pings are dropped. Resumed (hop non-nil, resume.go):
// FROM first, the resent frames the relay has skipped, the party's ACKs
// free the frames serveDown kept, and every hopAckEvery frames read wake
// serveDown for an ACK.
func serveUp(ctx context.Context, rd io.Reader, e *RelayEnd, alive func(), hop *carrierHop) error {
	// bytes are progress: a frame arriving slower than the bound (a QUIC
	// carrier recovering a loss, a starved party) is not silence
	rd = upProgress{rd, alive}
	from := hop == nil
	var skip uint64
	for {
		alive()
		k, n, err := readHeader(rd)
		switch {
		case err == io.EOF:
			return err
		case errors.Is(err, ErrFrame), err == nil && (k == FrameEnd || k == FrameNotice && n != 1 && (hop == nil || n != 9)):
			return ErrFrame
		case err != nil:
			return errStreamBroke
		}
		f := Frame{Kind: k}
		if f, err = readBody(rd, f, n); err != nil {
			return errStreamBroke
		}
		if k == FrameNotice {
			if nt, v, ok := hopValue(f); ok {
				switch {
				case nt == NoticeAck:
					e.hop.down.ack(v)
					continue
				case from:
					return ErrFrame // a second FROM
				}
				from = true
				have := e.hop.upN.Load()
				if v > have {
					e.lose()
					return errHopGap
				}
				skip = have - v
				continue
			}
			switch Notice(f.Body[0]) {
			case NoticePing:
				continue
			case NoticeDrain:
				return errDrained
			}
			return ErrFrame
		}
		if !from {
			return ErrFrame // a frame before FROM
		}
		if skip > 0 {
			skip--
			continue
		}
		if err := e.send(ctx, f, hop != nil); err != nil {
			return err
		}
		if hop != nil && e.hop.upN.Add(1)%hopAckEvery == 0 {
			select {
			case hop.wake <- struct{}{}:
			default:
			}
		}
	}
}

// upProgress is serveUp's reader: alive at every read that got bytes.
type upProgress struct {
	io.Reader
	alive func()
}

func (p upProgress) Read(b []byte) (int, error) {
	n, err := p.Reader.Read(b)
	if n > 0 {
		p.alive()
	}
	return n, err
}

// serveDown writes e's frames to the party: each stays held until its
// write returned (PIPE; a party that stopped reading holds it at most
// Abandon, when the relay's no-progress close ends the session too); a
// NOTICE ping after PingEvery with nothing to write; END with the
// session's end, or with the reader's refusal; it returns at END, a write
// error, or the carrier's end; true: END was written. Resumed (hop
// non-nil, resume.go): FROM first, then what the party has not acked,
// each frame kept until its ACK, and an ACK of what serveUp read before
// the next frame or when it wakes this writer.
func serveDown(ctx context.Context, conn net.Conn, e *RelayEnd, me *carrierHold, hop *carrierHop, sel *carrierSel) downEnd {
	held := int64(-1) // the body bytes of the frame take handed this carrier (-1: none)
	defer func() {
		if held >= 0 { // a write cut short: the frame is gone with the carrier (resumed: kept)
			e.written(held)
		}
	}()
	var wake chan struct{}
	var acked uint64
	told := peerTold{on: me} // what this carrier told of the other end's carriers (spec/ShareGone.tla Tell)
	var due <-chan struct{}  // Select: closed when the path is bad; nil once told
	if sel != nil {
		wake, due = sel.wake, sel.due
	}
	if hop != nil {
		wake = hop.wake
		from, fs := e.hop.down.resend()
		if writeHop(conn, hopNotice(NoticeFrom, from)) != nil {
			return downCut
		}
		// the ACK of what the carriers before read leads the frames, as
		// the party's does (HTTPMailbox.resend): one sent before may have
		// died with its carrier
		if acked = e.hop.upN.Load(); acked > 0 && writeHop(conn, hopNotice(NoticeAck, acked)) != nil {
			return downCut
		}
		for _, f := range fs {
			if writeHop(conn, f) != nil {
				return downCut
			}
		}
	}
	if hop == nil && writeHop(conn, e.wordsRead()) != nil {
		return downCut
	}
	for {
		select {
		case <-due: // the party is told once: it moves the carrier to QUIC (selectLoop)
			due = nil
			if !e.r.quicRoom() { // the QUIC pool holds no more legs: not told, stays on TCP (spec/QUICBudget.tla Notice)
				break
			}
			if writeHop(conn, Frame{Kind: FrameNotice, Body: []byte{byte(NoticeMigrate)}}) != nil {
				return downCut
			}
		default:
		}
		if v := e.hop.upN.Load(); hop != nil && v != acked {
			if writeHop(conn, hopNotice(NoticeAck, v)) != nil {
				return downCut
			}
			acked = v
		}
		tctx, tcancel := context.WithTimeout(ctx, e.r.tune.pingInterval())
		f, err := e.take(tctx, wake, &told)
		idle := err != nil && tctx.Err() != nil
		tcancel()
		switch {
		case err == nil:
			held = int64(len(f.Body))
		case errors.Is(err, errWake): // an ACK is due
			continue
		case errors.Is(err, errPeerNotice): // f: the other end's carriers attached or detached
		case ctx.Err() != nil:
			cause := context.Cause(ctx)
			if !refusal(cause) {
				return downCut
			}
			f = EndFrame(cause)
		case idle:
			f = Frame{Kind: FrameNotice, Body: []byte{byte(NoticePing)}}
		default:
			f = EndFrame(err)
		}
		kept := hop != nil && f.Kind != FrameNotice && f.Kind != FrameEnd
		if kept {
			if ok, relief := keepRoom(ctx, conn, e, hop, &acked, len(f.Body)); !ok {
				e.hop.down.add(f) // unwritten, kept: the next carrier resends it
				if relief {
					return downRelief
				}
				return downCut
			}
			e.hop.down.add(f) // before its write: one cut short is resent
		}
		_ = conn.SetWriteDeadline(time.Now().Add(writeLimit(f)))
		werr := writeFrameTo(conn, f)
		if held >= 0 {
			e.written(held)
			held = -1
		}
		if werr != nil {
			return downCut
		}
		if f.Kind == FrameEnd {
			return downEND
		}
	}
}

// downEnd is how serveDown ended.
type downEnd uint8

const (
	downCut    downEnd = iota // a write error, the carrier's or the session's end
	downEND                   // END was written
	downRelief                // a two-way wait: the carrier ends for its party's ACK (hopJam)
)

// keepRoom waits until the keep holds n more bytes within its charge
// (keepCharge.fit; spec/QUICBudget.tla Keep): the pool refused, the relay
// writes no more on this carrier until the party's ACK frees some
// (backpressure: the frame is held, never dropped), writing the ACKs due
// meanwhile. false: the carrier or the session ended first, or (relief)
// no ACK can come on this carrier: it sits behind a frame this end's
// reader holds for a box that waits for the other end's writer, which
// waits the same way (hopJam), so the carrier ends after what was written
// on it and the party's next one starts with its ACK.
func keepRoom(ctx context.Context, conn net.Conn, e *RelayEnd, hop *carrierHop, acked *uint64, n int) (ok, relief bool) {
	select {
	case <-hop.relief: // one told too late for the wait before
	default:
	}
	for !hop.keep.fit(e.hop.down.size() + n) {
		if relief {
			return false, true
		}
		e.hop.waiter.Store(hop)
		e.b.hopJam()
		select {
		case <-e.hop.down.freed():
		case <-hop.relief:
			relief = true // unless an ACK freed the keep meanwhile
		case <-hop.wake:
			if v := e.hop.upN.Load(); v != *acked {
				if writeHop(conn, hopNotice(NoticeAck, v)) != nil {
					e.hop.waiter.CompareAndSwap(hop, nil)
					return false, false
				}
				*acked = v
			}
		case <-ctx.Done():
			e.hop.waiter.CompareAndSwap(hop, nil)
			return false, false
		}
		e.hop.waiter.CompareAndSwap(hop, nil)
	}
	return true, false
}

// writeHop writes a resumed carrier's FROM, ACK or resent frame.
func writeHop(conn net.Conn, f Frame) error {
	_ = conn.SetWriteDeadline(time.Now().Add(writeLimit(f)))
	return writeFrameTo(conn, f)
}

// writeLimit bounds a frame's write: a record or ping a little past
// Abandon, so the relay's no-progress close ends the session first (a
// write cut at Abandon would count as progress, and the end would then
// wait out Abandon again, detached); END lingerTime (advisory: a party
// that reads nothing loses it).
func writeLimit(f Frame) time.Duration {
	if f.Kind == FrameEnd {
		return lingerTime
	}
	return Abandon + 5*time.Second
}

// refusal: the reader's end that the party is told (END with its notice),
// not a carrier that went away.
func refusal(err error) bool {
	return err != nil && err != io.EOF && !errors.Is(err, errStreamBroke) && !errors.Is(err, errSuperseded) && !errors.Is(err, errDrained) &&
		!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}

// writeFrameTo writes f's header and body in one write where the
// connection can (writev), without copying the body.
func writeFrameTo(w io.Writer, f Frame) error {
	k := kindByte[f.Kind]
	if k == 0 || len(f.Body) > MaxFrame {
		return fmt.Errorf("%w: %q, %d bytes", ErrFrame, f.Kind, len(f.Body))
	}
	n := len(f.Body)
	bufs := net.Buffers{{k, byte(n >> 16), byte(n >> 8), byte(n)}, f.Body} // #nosec G115 -- n <= MaxFrame < 1<<24, checked above
	_, err := bufs.WriteTo(w)
	return err
}

// HTTPStatus is the status of a mailbox error.
func HTTPStatus(err error) int {
	switch {
	case errors.Is(err, ErrUsedOrWrong):
		return http.StatusNotFound
	case errors.Is(err, ErrBudget):
		return http.StatusTooManyRequests
	case errors.Is(err, ErrBusy), errors.Is(err, ErrNotHere), errors.Is(err, ErrIssuerDown), errors.Is(err, ErrHeld), errors.Is(err, ErrPaused):
		return http.StatusServiceUnavailable
	case errors.Is(err, ErrFrame), errors.Is(err, errStreamBroke):
		return http.StatusBadRequest
	case err == errOpenTooLarge:
		return http.StatusRequestEntityTooLarge
	case errors.As(err, new(updateError)):
		return http.StatusBadRequest
	}
	return http.StatusGone
}

// WriteError answers err's notice and text ({"notice": n, "error": text},
// which Client maps back to err by the notice; the status is for HTTP's
// sake only); nothing when the client is gone.
func WriteError(w http.ResponseWriter, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	n, _ := noticeOf(err)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(HTTPStatus(err))
	_ = json.NewEncoder(w).Encode(struct {
		Notice Notice `json:"notice"`
		Error  string `json:"error"`
	}{n, err.Error()})
}

// MaxOpenBody is the largest open body the relay reads: a full token set
// (carriage.MaxSet bytes, 21848 as base64) and the open's other fields
// (under 1 KiB). It is the abuse bound: a larger body is refused (HTTP
// 413, notice update, the limit named) before more of it is read,
// nothing opened.
const MaxOpenBody = 32 << 10

// errOpenTooLarge is an open body over MaxOpenBody.
var errOpenTooLarge = updateErr(fmt.Sprintf("the open is over the relay's %d-byte limit; nothing was opened: update the app (or nfltr), whose opens stay under it", MaxOpenBody))

// updateError is ErrUpdate (errors.Is) with the relay's reason, which the
// client gets back as the error's text (errOf).
type updateError string

func (e updateError) Error() string        { return string(e) }
func (e updateError) Is(target error) bool { return target == ErrUpdate }

func updateErr(text string) error { return updateError(text) }

// tokensErr is the refusal of an open's token set carriage.Decode refused.
func tokensErr(err error) error {
	if errors.Is(err, carriage.ErrUnknownCritical) {
		return updateErr(fmt.Sprintf("this relay does not know a critical token of the open (%v); nothing was opened or spent: share again at another listed relay, or once this relay is updated", err))
	}
	return updateErr(fmt.Sprintf("the relay could not read the open's tokens (%v); nothing was opened or spent: update the app (or nfltr)", err))
}

// errRequest is an open or claim body the relay cannot read.
var errRequest = errors.New("the relay could not read this request (open takes {v, w, bytes[, tokens, share]}, a share's also its code's {relay, digits}; a share's claim {v, w, id, channel, relay, digits}, a pair's {v, w, id, sid}); update the app (or nfltr)")

// ServeOpen is POST open: {v, w, bytes[, tokens, share]}, a share's also {relay,
// digits} (w: the app's wire range [lo, hi], required:
// spec/WireVersion.tla; bytes: what the sender means to relay, so a budget
// refuses before any byte; 0 or none declares nothing; tokens: a token
// set, core/carriage, whose PlusPass is a Plus pass (an unknown critical
// type or a bad set is ErrUpdate with the reason, nothing opened; a body
// over MaxOpenBody is refused the same before it is read further);
// share: the pass's 16-byte share id, the same on every retry of the share,
// Rendezvous.OpenWire; relay, digits: the share's code placement, At)
// -> {sid, channel, expires, token[, quic]} (a share's code number is the
// channel and the relay's listed id, relaylist.List.Number) (quic: Rendezvous.QUICPort). A record version other than
// RecordVersion is refused (notice update) before anything opens.
func ServeOpen(w http.ResponseWriter, r *http.Request, rv *Rendezvous, kind Kind, ip netip.Addr) {
	var in struct {
		V      int    `json:"v"`
		W      *Wire  `json:"w"`
		Bytes  int64  `json:"bytes"`
		Tokens []byte `json:"tokens"` // a token set (core/carriage), base64
		Share  []byte `json:"share"`  // with a pass: the client's share id, 16 bytes
		App    bool   `json:"app"`    // an app's box (apps.go); a relay before it reads past it
		At
	}
	var tooLarge *http.MaxBytesError
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxOpenBody)).Decode(&in); errors.As(err, &tooLarge) {
		WriteError(w, errOpenTooLarge)
		return
	} else if err != nil || in.Bytes < 0 || !in.At.valid() || kind != KindShare && in.At != (At{}) || in.W == nil || !in.W.valid() {
		writeRequestErr(w)
		return
	}
	if in.V != RecordVersion {
		WriteError(w, ErrUpdate)
		return
	}
	tokens, err := carriage.Decode(in.Tokens, carriage.PlusPass)
	if err != nil {
		WriteError(w, tokensErr(err))
		return
	}
	pass := carriage.Find(tokens, carriage.PlusPass)
	if len(pass) > 0 && len(in.Share) != 16 {
		writeRequestErr(w)
		return
	}
	var share [16]byte
	copy(share[:], in.Share)
	var o Opened
	if in.App && kind == KindShare && len(pass) == 0 { // a pass pays for its own
		o, err = rv.OpenApp(ip, in.Bytes, in.At, *in.W)
	} else {
		o, err = rv.OpenWire(r.Context(), kind, ip, in.Bytes, pass, share, in.At, *in.W)
	}
	if err != nil {
		WriteError(w, err)
		return
	}
	out := map[string]any{"sid": o.SID[:], "channel": o.Channel, "expires": o.Expires, "token": o.Token}
	if o.Signal {
		out["signal"] = true // signalling only: the free relay is paused (ErrPaused)
		if errors.Is(o.Paused, ErrPausedMonth) {
			out["month"] = true // until the month turns
		}
	}
	if kind == KindShare {
		out["park"] = true // this relay holds a share whose end is paused (park.go)
	}
	if o.Life > 0 {
		out["life"] = o.Life // an app's box ends so many seconds after its claim
	}
	if rv.QUICPort > 0 {
		out["quic"] = rv.QUICPort
	}
	if rv.Drain {
		out["drain"] = true // this relay drains carriers itself (RaceHeader, DrainHeader)
	}
	writeJSON(w, out)
}

// writeRequestErr refuses an unreadable request (notice update: an app
// that sends one is not this version).
func writeRequestErr(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(struct {
		Notice Notice `json:"notice"`
		Error  string `json:"error"`
	}{NoticeUpdate, errRequest.Error()})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}
