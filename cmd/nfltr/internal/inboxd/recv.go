// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// Bounds of a recv service: a session's Transfer after the hello; how long
// its sender may take for recvChunk after it, and to read a word to it; a
// receive's wait for one more session of its transfer (xfer.Receiving.Open);
// how long an ended transfer's answer is kept for its late sessions.
const (
	RecvTransferWait = 30 * time.Second
	RecvQuiet        = 2 * time.Minute
	recvChunk        = 64 << 10
	recvEndedLife    = time.Hour
	recvProgress     = time.Second // the pause between a receive's receiving events
)

var RecvOpenWait = 30 * time.Second // a test's shorter

// RecvService is serve --recv DIR: nfltr-send's receive
// (xfer.ReceiveFrom) into DIR, its sessions the client's. A transfer's
// first session to arrive starts its receive; each later one is the
// receive's next session (xfer.Receiving.Open), so a client running K at
// once stripes as nfltr-send's receiver does. A receive serves one run: a
// session of another run (a cp re-run after a cut) ends the receive under
// way (its stage stays) and starts the next, which resumes from it. A
// session of a transfer
// that ended gets its answer: the commit's (xfer.Retell), or the
// refusal's (xfer.Refuse). ev, when set, gets each receive's events:
// receiving (bytes_in of total: at its start, then at most every
// recvProgress), then received or receive_failed (message: why).
type RecvService struct {
	Dir    string
	ev     func(RecvEvent)
	once   func() // nil, or run after the first receive ended (--once)
	Log    Book   // where each receive's end is told
	onceDo sync.Once
	Mu     sync.Mutex
	More   map[[16]byte]*recvTransfer // transfers under way
	ended  map[[16]byte]recvEnd
	off    *xfer.Refusal // stop's: no transfer is taken any more
	// grant, when set, says where each transfer lands and what its sender
	// may do (grantserve.go); dir is then "".
	grant *GrantGate
	// Writing is xfer's Receiving.Writing (a test's moment inside a commit).
	Writing func(name string, n int) error
}

// recvTransfer is a receive under way: its next sessions, and end, closed
// once its recvEnd is kept.
type recvTransfer struct {
	run    [8]byte
	bytes  func() // some came
	more   chan *recvConn
	waits  chan func() bool // xfer's Receiving.Waiting: whether a session of more is taken yet
	end    chan struct{}
	Cancel context.CancelCauseFunc
	turn   *Turn // its place, or its wait for one
}

// ErrRerun ends a receive whose transfer a newer run (a cp re-run) took over.
var ErrRerun = errors.New("a newer cp of these files took over the transfer; its stage stays for it")

type recvEnd struct {
	run [8]byte // the run of the session that started the receive
	a   xfer.Answer
	err error
	at  time.Time
}

// cut is whether the receive ended because its sessions did, with no answer
// of its own: cp's next session goes on where it stopped, in a new receive.
func (e recvEnd) cut() bool {
	return !e.a.OK && !errors.Is(e.err, xfer.ErrRefused) && !errors.Is(e.err, xfer.ErrProtocol) && !errors.Is(e.err, ErrRerun)
}

// RecvEvent is one event of a receive (recvService.ev).
type RecvEvent struct {
	Event, Transfer string
	BytesIn, Total  *int64
	Message         string
}

func NewReceive(dir string, once func(), ev func(RecvEvent), log Book) *RecvService {
	return &RecvService{Dir: dir, once: once, ev: ev, Log: log, More: map[[16]byte]*recvTransfer{}, ended: map[[16]byte]recvEnd{}}
}

// Stop ends the service with a word for its senders: a transfer under way,
// and each that comes on a session open already, is refused with why, its
// verified part kept. One whose files are being put in place, or are,
// still gets its commit's answer (send spec/CopyEnd.tla Off).
func (s *RecvService) Stop(why string) { s.stopWith(&xfer.Refusal{Message: why}) }

func (s *RecvService) stopWith(why *xfer.Refusal) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	s.off = why
	for _, tr := range s.More {
		tr.Cancel(s.off)
	}
}

// recvConn is a session the receive takes (xfer.Session): done closes
// at its Close or Reset, when the session's own handler may return.
// claimed: the receive took it, or it was answered as a late one.
//
// A sender that stops, its connection alive, would keep the session's places
// (the grant's, the store's) for ever: the session is reset once its reads
// waited RecvQuiet for recvChunk, or one write did. The time that the receive
// itself takes (a slow disk, a commit) is not counted.
type recvConn struct {
	net.Conn
	claimed atomic.Bool
	once    sync.Once
	done    chan struct{}
	bytes   func() // some came
	turn    *Turn  // its transfer's
	quiet   *time.Timer
	waited  time.Duration // for the bytes since the last recvChunk
	came    int           // of it
}

func (c *recvConn) Read(p []byte) (int, error) {
	if left := RecvQuiet - c.waited; c.quiet == nil {
		c.quiet = time.AfterFunc(left, c.stuck)
	} else {
		c.quiet.Reset(left)
	}
	began := time.Now()
	n, err := c.Conn.Read(p)
	c.quiet.Stop()
	c.waited += time.Since(began)
	if c.came += n; c.came >= recvChunk {
		c.came, c.waited = 0, 0
	}
	c.turn.got(n)
	if n > 0 && c.bytes != nil {
		c.bytes()
	}
	return n, err
}

func (c *recvConn) Write(p []byte) (int, error) {
	defer time.AfterFunc(RecvQuiet, c.stuck).Stop()
	return c.Conn.Write(p)
}

func (c *recvConn) stuck() { _ = c.Reset() }

func (c *recvConn) claim() bool { return c.claimed.CompareAndSwap(false, true) }

func (c *recvConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

func (c *recvConn) Reset() error {
	c.once.Do(func() { close(c.done) })
	if r, ok := c.Conn.(interface{ Reset() error }); ok {
		return r.Reset()
	}
	return c.Conn.Close()
}

// Place is where s keeps what arrives.
func (s *RecvService) place() Place {
	switch {
	case s.grant != nil:
		return PlaceOf(s.grant.root, s.grant.S.Dir)
	case s.Log.Beside() != "":
		return PlaceOf(s.Dir, s.Log.Beside())
	}
	return DiskPlace{s.Dir} // nfltr serve --recv
}

func (s *RecvService) Session(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(RecvTransferWait)) // a sender that reads nothing has the session no longer either
	if _, err := io.WriteString(c, push.RecvHello); err != nil {
		return
	}
	t, err := push.ReadTransfer(c)
	_ = c.SetReadDeadline(time.Time{})
	if err == nil && (t.Link || t.Code) && !t.Look && !t.Share && !t.Back {
		if t.Link {
			_, err = io.WriteString(c, push.LinkHello)
		}
		if t.Code && err == nil {
			_, err = io.WriteString(c, push.CodeHello)
		}
	}
	_ = c.SetWriteDeadline(time.Time{})
	if m, ok := c.(*meteredConn); ok && m.buffer != nil && errors.Is(err, push.ErrBuffer) {
		m.buffer(t)
		return
	}
	if err != nil {
		return
	}
	if t.Look || t.Share || t.Back { // offers nothing; a service that is no grant's has nothing to say, and one with an account behind it opens no share
		if s.grant != nil {
			_ = c.SetWriteDeadline(time.Now().Add(RecvTransferWait))
			a := s.grant.about()
			if m, ok := c.(*meteredConn); ok && m.say != nil {
				a = m.say(t)
			}
			_ = push.WriteAbout(c, a)
		}
		return
	}
	s.serve(c, t)
}

// serve routes session c of transfer t: an ended transfer's answer to a
// session of its run, one more session to a receive under way, else a new
// receive.
func (s *RecvService) serve(c net.Conn, t push.Transfer) {
	rc := &recvConn{Conn: c, done: make(chan struct{})}
	if s.grant != nil {
		s.grant.taken(t.ID) // before the lock: it may ask a bucket
	}
	s.Mu.Lock()
	if e, ok := s.ended[t.ID]; ok && e.run == t.Run && !e.cut() {
		s.Mu.Unlock()
		e.tell(rc)
		return
	}
	if tr, ok := s.More[t.ID]; ok {
		s.Mu.Unlock()
		if m, ok := c.(*meteredConn); ok && tr.run == t.Run {
			m.tr.Store(tr)
		}
		if tr.run != t.Run { // a re-run: the cut run's sessions may hang for long yet
			tr.Cancel(ErrRerun)
			<-tr.end
			s.serve(c, t)
			return
		}
		rc.bytes, rc.turn = tr.bytes, tr.turn
		s.later(tr, t, rc)
		return
	}
	if s.off != nil {
		e := recvEnd{a: xfer.Answer{Message: s.off.Message, Refused: s.off.Word}}
		s.Mu.Unlock()
		e.tell(rc)
		return
	}
	if t.Link { // refused before a byte of a file: a link, or nothing
		if why := s.Log.NoLink(s.Dir, t.Once); why != "" {
			s.Mu.Unlock()
			recvEnd{a: xfer.Answer{Message: why}}.tell(rc)
			return
		}
	}
	if t.Code {
		if why := s.Log.NoCodes(); why != "" {
			s.Mu.Unlock()
			recvEnd{a: xfer.Answer{Message: why}}.tell(rc)
			return
		}
	}
	if s.grant != nil {
		if a, ok := s.grant.already(t.ID); ok {
			s.Mu.Unlock()
			recvEnd{a: a}.tell(rc)
			return
		}
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	arrives := s.Log.Arrives()
	rc.bytes = arrives.Bytes
	tr := &recvTransfer{run: t.Run, bytes: arrives.Bytes, more: make(chan *recvConn, push.MaxSessions), waits: make(chan func() bool, push.MaxSessions), end: make(chan struct{}), Cancel: cancel,
		turn: &Turn{cut: func() { cancel(errTurn) }}}
	rc.turn = tr.turn
	pl := s.place()
	s.More[t.ID] = tr
	if m, ok := c.(*meteredConn); ok {
		m.tr.Store(tr)
	}
	s.Mu.Unlock()
	defer arrives.End()
	rc.claim()
	id := hex.EncodeToString(t.ID[:8])
	var total, held, got int64
	var last time.Time
	var progMu sync.Mutex
	receiving := func(n int64, force bool) {
		progMu.Lock()
		defer progMu.Unlock()
		got = held + n
		if s.ev == nil || !force && time.Since(last) < recvProgress {
			return
		}
		last = time.Now()
		n += held
		s.ev(RecvEvent{Event: "receiving", Transfer: id, BytesIn: &n, Total: &total})
	}
	var done, rerun bool
	in := Landed{Transfer: id, Link: t.Link, Once: t.Once, Code: t.Code}
	// end keeps the receive's end, once: at its commit, before the sender is
	// answered, or when ReceiveFrom returned without one. The entry comes
	// first, so a transfer that anyone is told of is listed.
	end := func(a *xfer.Answer, names []string, err error) {
		if done {
			return
		}
		done = true
		if !a.OK && context.Cause(ctx) == errTurn { //nolint:errorlint // our own sentinel, never wrapped
			err = errTurn
		}
		// taken over by a re-run: only a receive that did not commit
		if rerun = !a.OK && context.Cause(ctx) == ErrRerun; rerun { //nolint:errorlint // our own sentinel, never wrapped
			err = ErrRerun
			if s.grant != nil {
				s.grant.ended(t.ID)
			}
		} else {
			progMu.Lock()
			n := got
			progMu.Unlock()
			if s.grant != nil {
				if in.From = s.grant.label; a.OK {
					a.Receipt = s.grant.Landed(transferKey(t.ID))
				}
				s.grant.ended(t.ID)
			}
			a.Link = s.Log.Ended(c, names, *a, err, n, in)
		}
		s.Mu.Lock()
		delete(s.More, t.ID)
		for id, old := range s.ended {
			if time.Since(old.at) > recvEndedLife {
				delete(s.ended, id)
			}
		}
		s.ended[t.ID] = recvEnd{run: t.Run, a: *a, err: err, at: time.Now()}
		s.Mu.Unlock()
		close(tr.end)
		slog.Default().Info("serve --recv", "ok", a.OK, "files", a.Files, "bytes", a.Bytes, "message", a.Message, "err", err)
		s.said(id, *a, err)
	}
	r := xfer.Receiving{
		Writing:   s.Writing,
		Busy:      tr.turn.busy,
		Waiting:   tr.waits,
		Committed: func(a *xfer.Answer, names []string) { end(a, names, nil) },
		Check: func(m xfer.Manifest) error {
			in.Offer = m
			return s.Log.Fits(t, s.Dir, m)
		},
		Manifest: func(m xfer.Manifest) { in.Offer = m }, // the names as they are on the disk: what a link to them reads
		Start:    func(all, h int64) { total, held = all, h; arrives.Begin(); receiving(0, true) },
		Progress: func(n int64) { receiving(n, false) },
		Open: func(ctx context.Context) (xfer.Session, error) {
			wait := time.NewTimer(RecvOpenWait)
			defer wait.Stop()
			for {
				select {
				case m := <-tr.more:
					if m.claim() {
						return m, nil
					}
				case <-wait.C:
					return nil, errors.New("the client opened no more session of the transfer")
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
		},
	}
	k, leave, err := s.turn(ctx, pl, int(t.Sessions), tr.turn)
	if err != nil {
		var a xfer.Answer
		if why, ok := errors.AsType[*xfer.Refusal](err); ok {
			a, err = xfer.Answer{Message: why.Message, Refused: why.Word}, fmt.Errorf("%w: %w", xfer.ErrRefused, why)
			recvEnd{a: a}.tell(rc)
		}
		_ = rc.Close()
		end(&a, nil, err)
		return
	}
	defer leave() // once its end is noted
	if s.grant != nil {
		s.grant.receiving(t.ID, &r, &in)
	} else {
		pl.Into(&r, "", "", PlaceNote{Sender: Sender(c)}, &in)
	}
	r.K = k
	a, err := xfer.ReceiveFrom(ctx, rc, r)
	end(&a, nil, err)
	if s.once != nil && !rerun { // --once: the re-run's receive ends it
		s.onceDo.Do(s.once)
	}
}

// turn waits until the transfer of t has a place: its grant's, then pl's.
func (s *RecvService) turn(ctx context.Context, pl Place, sessions int, t *Turn) (k int, leave func(), err error) {
	first := func() {}
	if s.grant != nil {
		g, err := s.grant.S.Read(s.grant.Id)
		if err != nil {
			return 0, nil, errUnreadable
		}
		if first, err = s.grant.turns.Wait(ctx, g.Senders, t, errBusy(g)); err != nil {
			return 0, nil, err
		}
	}
	k, then, err := pl.Take(ctx, sessions, t)
	if err != nil {
		first()
		return 0, nil, err
	}
	t.begin()
	return k, func() { then(); first() }, nil
}

// said is a receive's end as an event: received, or receive_failed and why.
func (s *RecvService) said(id string, a xfer.Answer, err error) {
	if s.ev == nil {
		return
	}
	if a.OK {
		s.ev(RecvEvent{Event: "received", Transfer: id, BytesIn: &a.Bytes, Message: a.Message})
		return
	}
	why := a.Message
	if why == "" && err != nil {
		why = err.Error()
	}
	if why == "" {
		why = "the transfer ended without a commit"
	}
	s.ev(RecvEvent{Event: "receive_failed", Transfer: id, Message: why})
}

// later serves a session of transfer t after its first, while its
// receive tr is under way: the receive's when it takes it (Open); else,
// once tr ended, it is routed again (serve): told the end of its run.
func (s *RecvService) later(tr *recvTransfer, t push.Transfer, rc *recvConn) {
	select {
	case tr.more <- rc:
		select {
		case tr.waits <- func() bool { return !rc.claimed.Load() }:
		default: // others wait already
		}
	case <-tr.end:
	case <-time.After(RecvOpenWait):
		if rc.claim() {
			recvEnd{a: xfer.Answer{Message: "more sessions of this transfer than it runs at once"}}.tell(rc)
		}
		return
	}
	select {
	case <-rc.done: // the receive took it and is through with it
		return
	case <-tr.end:
	}
	if !rc.claim() { // taken: the receive closed it before it ended
		<-rc.done
		return
	}
	s.serve(rc.Conn, t)
}

// tell answers a session of an ended transfer: the commit's answer, else
// the refusal (the sender's manifest read meanwhile: a refusal written
// while the sender's manifest waits unread could wait for ever).
func (e recvEnd) tell(c io.ReadWriter) {
	if e.a.OK {
		_ = xfer.Retell(c, e.a)
		return
	}
	go io.Copy(io.Discard, c) //nolint:errcheck // ends at the session's close
	msg := e.a.Message
	if msg == "" && e.err != nil {
		msg = e.err.Error()
	}
	if msg == "" {
		msg = "the transfer ended without a commit"
	}
	_ = xfer.RefuseWith(c, &xfer.Refusal{Message: msg, Word: e.a.Refused})
}

// Sender is who opened c as the relay names it (agent.Caller), else
// "unknown".
func Sender(c net.Conn) string {
	if rc, ok := c.(*recvConn); ok {
		c = rc.Conn
	}
	if q, ok := c.(interface{ Caller() (agent.Caller, bool) }); ok {
		if who, ok := q.Caller(); ok {
			if who.MachineName != "" {
				return who.MachineName
			}
			return who.Machine
		}
	}
	return "unknown"
}
