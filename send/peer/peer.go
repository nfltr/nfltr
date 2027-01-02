// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package peer connects two programs of an app that anyone runs, on any two
// machines, with no account and no server of the app's own: one side calls
// Offer and shows its code, the other calls Join with it, and each has the
// same Session, on which both open and accept streams.
//
//	code, s, err := peer.Offer(ctx, peer.Options{}) // one side: show code
//	s, err := peer.Join(ctx, code, peer.Options{})  // the other side
//	st, err := s.Open(ctx, "chat")                  // either side
//	st, err := s.Accept(ctx)                        // the other: st.Name() is "chat"
//
// The code pairs the two (CPace: one guess, then the code is spent) and
// everything between them is encrypted end to end. A session starts through
// the relay and moves by itself to a direct path when one is found; without
// one it stays on the relay.
//
// # Meeting again
//
// A code pairs the two for one session. To find each other again with no code,
// after a restart or when the relay's hour is over, each side stores the session's
// Pairing, a secret of a few hundred bytes, and both call Meet:
//
//	p, err := s.Pairing(ctx)                   // both sides: store p
//	s, err := peer.Meet(ctx, p, peer.Options{}) // both sides, later
//
// This package stores nothing. A side that deletes its Pairing has ended it for
// both; Session.Remove ends a session that is up with it.
//
// # Who learns what
//
// The other side learns this machine's IP addresses, the public one and
// those of its local networks, unless either side sets RelayOnly: then
// neither learns any. The relay learns both public addresses, when the two
// were connected and how many bytes it carried; never the code's words or
// what the streams say. It learns also that the session is an app's: the
// package says so, for the relay to hold apps to a part of its room. The
// label is this package's word, not a proof.
//
// # When a session ends
//
// A session outlives a lost network: both sides attach again on the relay or
// a direct path, and every stream goes on where it stopped. After a minute
// without one the relay may give it up (ErrPeerGone).
//
// An unused code lasts 10 minutes. A direct session lasts until you close it; on
// nfltr.xyz a relayed one lasts an hour, and your app is told before it ends
// (Ending). Then both sides read ErrOver, on every stream, and call Meet, or
// pair again, to go on in a new one. What the relay carries of a session is held
// to its byte limits (ErrBudget). Its hour and its limits are the operator's to
// set on a relay of your own (Options.Relay).
//
// A direct session whose path dies goes on through the relay. After more than
// the relay's hour that takes a Pairing, which one of the two sides asked for
// while they were connected: with it the session gets a new hour there by
// itself, without one it ends (ErrPathLost). A side that is silent for two
// minutes is given up, and Remove ends a session with a side that is not to
// come back.
//
// # Datagrams
//
// A session's streams share one connection: a lost packet delays them all. For
// what is worth nothing late, a call's sound or a game's positions, there are
// datagrams beside them (SendDatagram, ReceiveDatagram): each arrives at once or
// not at all. They go on a direct path only, and Datagrams says whether they go
// now. Everything that must arrive belongs on a stream.
package peer

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/send/share"
)

// DefaultRelay is the relay of Options without one.
const DefaultRelay = "nfltr.xyz"

// Options are the choices of Offer and Join. Both sides name the same Relay.
type Options struct {
	// Relay is the relay's host, or host:port when not 443, with a
	// certificate the system trusts; "": DefaultRelay.
	Relay string
	// RelayOnly keeps the session on the relay: neither side learns an
	// address of the other. One side's is enough.
	RelayOnly bool
	// Logger gets what the package does and the causes of its errors;
	// nil: none.
	Logger *slog.Logger

	met    Pairing  // Meet's: what the session's two sides met with
	boxFor *Session // a meeting's that opens a box for it, and no session (life.go)
	lab    *lab     // a test's relay
}

// lab is a test's network in place of the system's.
type lab struct {
	http  *http.Client
	base  string // the box's URL
	nf1   nfnet.Config
	agent func(context.Context) context.Context // the listener's dials
	plain bool                                  // its box is no app's: an ordinary share's
	stays bool                                  // a changed program: it does not end with its box
}

const (
	// The bounds of the pairing's steps and of a Close.
	stepWait  = 30 * time.Second
	closeWait = 5 * time.Second
	wordWait  = 3 * time.Second // for the relay's word of why a connection ended
	// detach is how long the two go on attaching again with no way to each
	// other. The relay frees a box after a minute with one side away
	// (anonshare.Abandon), which ends the session first and says why.
	detach = 2 * time.Minute
)

// outlives is the streams' own watch on the other side: later than detach,
// for what is under them notices a lost connection and makes the next one.
var outlives = link.Liveness{Interval: link.MaxLivenessInterval, Timeout: detach}

// The sealed words that end a session: a side's Close, and its Remove. They go
// over the box, which lives when a path died, and on a stream (say), which is
// there without a box. The box's CLOSE after one is the relay's to forge, and
// says nothing alone.
const (
	wordDone    = "done"
	wordRemoved = "removed"
)

// digits are a code's relay digits: the number ends in relaylist.Nines of
// them, "the relay this program names".
const digits = 2

// relay is o's relay host as an nf1 address names it (no :443).
func (o Options) relay() string {
	if o.Relay == "" {
		return DefaultRelay
	}
	return strings.TrimSuffix(o.Relay, ":443")
}

func (o Options) client() *anonshare.Client {
	c := &anonshare.Client{Base: "https://" + o.relay(), App: true, At: anonshare.At{Relay: relaylist.Nines(digits), Digits: digits}}
	if o.lab != nil {
		c.Base, c.HTTP, c.Dial = o.lab.base, o.lab.http, anonshare.DialUpgrade
		c.App = c.App && !o.lab.plain
	}
	return c
}

func (o Options) config() nfnet.Config {
	if o.lab != nil {
		c := o.lab.nf1
		c.Detach = detach
		return c
	}
	c := nfnet.Config{Relay: o.relay(), AgentRelay: o.relay(), Logger: o.Logger, Detach: detach}
	if _, _, err := net.SplitHostPort(c.AgentRelay); err != nil {
		c.AgentRelay += ":443"
	}
	return c
}

func (o Options) direct() nfnet.DirectMode {
	if o.RelayOnly {
		return nfnet.DirectRelayed
	}
	return nfnet.DirectOn
}

// agentName is a listener's name at the relay: one of its own each time.
func agentName() string {
	var id [4]byte
	_, _ = rand.Read(id[:])
	return "peer-" + hex.EncodeToString(id[:])
}

// Offer opens a session at the relay and returns the code that joins it, to
// be shown to one other person, and the session. The session waits for them:
// its Open and Accept return once they joined, or say why nobody can.
// ctx bounds Offer alone.
func Offer(ctx context.Context, o Options) (code string, s *Session, err error) {
	cfg := o.config()
	addr, _, err := nf1.Mint(cfg.Relay)
	if err == nil && !o.RelayOnly {
		addr, err = addr.WithDirect()
	}
	if err != nil {
		return "", nil, o.fail(ctx, err)
	}
	cfg.Agent = agentName()
	lctx, cancel := context.WithTimeout(ctx, stepWait)
	defer cancel()
	if o.lab != nil && o.lab.agent != nil {
		lctx = o.lab.agent(lctx)
	}
	// The address is registered while the box opens: neither needs what the
	// other brings, and the code needs both.
	var ln *nfnet.Listener
	var lerr error
	served := make(chan struct{})
	go func() {
		defer close(served)
		ln, lerr = nfnet.Listen(lctx, cfg, "peer", nfnet.ListenOptions{Address: addr, Share: true, Single: true, Direct: o.direct()})
	}()
	op, err := o.client().Open(ctx, anonshare.KindShare, 0)
	signal := err == nil && o.RelayOnly && op.Mailbox.(*anonshare.HTTPMailbox).Signal()
	if err != nil || signal {
		cancel()
	}
	<-served
	if err != nil {
		if ln != nil {
			_ = ln.Close()
		}
		return "", nil, o.fail(ctx, err)
	}
	mb := op.Mailbox.(*anonshare.HTTPMailbox)
	s = newSession(o, mb)
	s.host, s.addr = true, addr
	if ln != nil {
		s.onClose(ln.Close)
	}
	if signal {
		return "", nil, s.abandon(ctx, anonshare.ErrPaused)
	}
	if lerr != nil {
		return "", nil, s.abandon(ctx, lerr)
	}
	code, sd, err := sender(op)
	if err != nil {
		return "", nil, s.abandon(ctx, err)
	}
	go s.serve(sd, mb, addr, ln)
	return code, s, nil
}

// Join joins the session of code, which the other side's Offer returned, and
// returns this side's Session once the two are connected. ctx bounds Join
// alone. A wrong code spends the other side's: they Offer again.
func Join(ctx context.Context, code string, o Options) (*Session, error) {
	channel, pw, err := split(code)
	if err != nil {
		return nil, o.fail(ctx, err)
	}
	cfg := o.config()
	d, err := nfnet.NewDialer(cfg)
	if err != nil {
		return nil, o.fail(ctx, err)
	}
	rctx := ctx
	if o.lab != nil && o.lab.agent != nil {
		rctx = o.lab.agent(ctx)
	}
	// Its connection to the relay comes up while the two pair. No session is
	// on it before the code is proved (relay spec/FirstWords.tla QuietUnpaired).
	d.Ready(rctx, cfg.Relay, o.direct())
	mb, sid, err := o.client().ClaimChannel(ctx, channel)
	if err != nil {
		_ = d.Close()
		return nil, o.fail(ctx, err)
	}
	s := newSession(o, mb)
	s.onClose(d.Close)
	box, target, err := share.Claim(ctx, mb, secretOf(sid, pw), cfg.Relay)
	if err != nil {
		return nil, s.abandon(ctx, err)
	}
	s.rid = target.Address.RID
	s.watch(box)
	dctx, cancel := context.WithTimeout(rctx, stepWait)
	defer cancel()
	// The streams' hello goes right behind this side's proof, a trip between
	// the two before the dial returns; the other side reads it only once the
	// proof passed (DialOptions.First).
	hello := helloOf(dctx)
	c, err := d.DialTarget(dctx, target, nfnet.DialOptions{Direct: o.direct(), First: hello})
	if err != nil {
		return nil, s.abandon(ctx, err)
	}
	lc, err := link.Client(dctx, &greeted{Conn: c, hello: hello}, link.Config{Liveness: outlives})
	if err != nil {
		return nil, s.abandon(ctx, err)
	}
	s.run(c, lc)
	return s, nil
}

// helloOf is what link.Client writes first: it depends on the Config alone.
func helloOf(ctx context.Context) []byte {
	var r recorder
	_, _ = link.Client(ctx, &r, link.Config{Liveness: outlives})
	return r.b
}

// recorder keeps what is written to it, and has nothing to read.
type recorder struct {
	net.Conn
	b []byte
}

func (r *recorder) Write(p []byte) (int, error) { r.b = append(r.b, p...); return len(p), nil }
func (r *recorder) Read([]byte) (int, error)    { return 0, io.EOF }
func (r *recorder) SetDeadline(time.Time) error { return nil }

// greeted is a connection whose first write, the hello, went with the dial.
type greeted struct {
	*nfnet.Conn
	hello []byte
}

func (g *greeted) Write(p []byte) (int, error) {
	if g.hello != nil {
		g.hello = nil
		return len(p), nil
	}
	return g.Conn.Write(p)
}

// Session is one side's end of a connected pair. Its methods are safe from
// any goroutine.
type Session struct {
	o      Options
	host   bool                  // this side offered
	addr   *nf1.Listener         // the offering side's: what its boxes bind
	rid    [capaddr.RIDSize]byte // the joining side's: the address it is connected to
	ending chan time.Duration    // Ending's, one slot
	ctx    context.Context       // ends with the session
	cancel context.CancelFunc
	up     chan struct{} // closed: the two are connected (mux, conn)
	down   chan struct{} // closed: the connection between the two ended
	told   chan struct{} // closed: the box ended, and the session with it
	done   chan struct{} // closed: the session ended (err)
	gone   chan struct{} // closed: and all of it stopped
	err    error
	mine   error     // mu: this side ends it, and why
	once   sync.Once // end's

	mu      sync.Mutex
	conn    *nfnet.Conn
	mux     *link.Mux
	mb      *anonshare.HTTPMailbox // nil: it goes on without a box (outlives)
	box     *anonshare.Session
	bye     bool // the other side said that it closes the session
	closers []func() error
	opening chan struct{}        // one slot: Open's turn, for the order; never mu, which the end takes
	opened  uint64               // opening: streams this side opened
	streams map[*Stream]struct{} // open on this side
	early   map[uint64]*Stream   // the other side's, not accepted yet, by their number (nil: reset)
	next    uint64               // the next Accept's
	arrived chan struct{}        // closed at the next arrival
	pairs   pairs

	datagrams *agent.SessionDatagrams // set before up closes; nil: this session has none
	came      chan []byte             // the other side's, for ReceiveDatagram
}

func newSession(o Options, mb *anonshare.HTTPMailbox) *Session {
	s := &Session{o: o, mb: mb, up: make(chan struct{}), down: make(chan struct{}), told: make(chan struct{}), done: make(chan struct{}), gone: make(chan struct{}),
		streams: map[*Stream]struct{}{}, early: map[uint64]*Stream{}, arrived: make(chan struct{}), ending: make(chan time.Duration, 1), opening: make(chan struct{}, 1), came: make(chan []byte, datagramsKept),
		pairs: pairs{gave: make(chan struct{}), got: make(chan struct{})}}
	if o.met != nil {
		s.pairs.once.Do(func() {})
		s.pairs.heard, s.pairs.kept = true, o.met
		close(s.pairs.gave)
		close(s.pairs.got)
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	return s
}

// onClose has the session's end call f: now, when it ended already.
func (s *Session) onClose(f func() error) {
	s.mu.Lock()
	over := s.Err() != nil
	if !over {
		s.closers = append(s.closers, f)
	}
	s.mu.Unlock()
	if over {
		_ = f()
	}
}

// serve is the offering side's pairing: the exchange, then the other side's
// one connection.
func (s *Session) serve(sd *anonshare.Sender, mb anonshare.Mailbox, addr *nf1.Listener, ln *nfnet.Listener) {
	box, err := share.Offer(s.ctx, sd, mb, addr)
	if errors.Is(err, anonshare.ErrExpired) {
		err = errUnused
	}
	if err != nil {
		s.end(err)
		return
	}
	s.watch(box)
	nc, err := ln.Accept()
	if err != nil {
		s.lost(err)
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, stepWait)
	defer cancel()
	lc, _, err := link.Server(ctx, nc, link.Config{Auth: link.NoAuth, Liveness: outlives})
	if err != nil {
		s.lost(err)
		return
	}
	s.run(nc.(*nfnet.Conn), lc)
}

// watch ends the session with its box: the other side's word, or the relay's
// (its time, its budget, the other side gone), unless the session needs no box
// (outlives).
func (s *Session) watch(box *anonshare.Session) {
	s.mu.Lock()
	s.box = box
	life := s.mb.Life()
	s.mu.Unlock()
	over := make(chan struct{})
	go s.warn(life, over)
	go func() {
		w, err := box.RecvWord(s.ctx)
		close(over)
		if err != nil && (s.outlives(err) || s.o.lab != nil && s.o.lab.stays) {
			return
		}
		close(s.told)
		switch {
		case err != nil:
			select {
			case <-s.up: // whatever took it from a session that ran: ErrPeerGone where no cause says more
				err = errors.Join(err, errLost)
			default:
			}
		case string(w) == wordDone:
			err = errDone
			select { // what it sent before comes first
			case <-s.down:
			case <-time.After(closeWait):
			case <-s.done:
			}
		case string(w) == wordRemoved:
			err = errRemoved
		default:
			err = anonshare.ErrRecord
		}
		s.end(err)
	}()
}

// run serves the streams of the connected pair.
func (s *Session) run(c *nfnet.Conn, lc *link.Conn) {
	m := link.NewMux(lc)
	s.mu.Lock()
	s.conn, s.mux = c, m
	s.mu.Unlock()
	if s.datagrams = c.Datagrams(); s.datagrams != nil {
		s.datagrams.OnDatagram(s.keep)
	}
	close(s.up)
	go func() {
		err := m.Serve(s.take)
		close(s.down)
		s.lost(err)
	}()
}

// lost ends the session after its connection failed: with the box's word
// when it comes, which says why.
func (s *Session) lost(err error) {
	s.mu.Lock()
	bye := s.bye
	s.mu.Unlock()
	if bye {
		s.end(errDone)
		return
	}
	select {
	case <-s.told:
		return // watch ends it
	case <-s.done:
		return
	case <-time.After(wordWait):
	}
	s.end(errors.Join(errLost, err))
}

// end ends the session with err, the first one's, and returns once all of
// it stopped.
func (s *Session) end(err error) {
	first := false
	s.once.Do(func() { // the error alone: a lock is never held over the closes
		first = true
		s.mu.Lock()
		defer s.mu.Unlock() // with done: onClose adds nothing after it
		if s.mine != nil {  // this side's own end, which the box's answers
			err = s.mine
		}
		s.err = s.o.fail(s.ctx, err)
		close(s.done)
	})
	if !first {
		<-s.gone
		return
	}
	defer close(s.gone)
	s.cancel()
	s.mu.Lock()
	c, m, mb, closers := s.conn, s.mux, s.mb, s.closers
	free := mb != nil && (s.mine != nil || s.box == nil) // not after the other side's word: it frees the box
	s.mu.Unlock()
	if m != nil {
		// Its last bytes wait for the other side's acknowledgement, which a
		// side that ended first may never send: that one waits closeWait for
		// them after this side's word (watch), so nothing arrives later.
		cut := time.AfterFunc(closeWait, func() { _ = c.Reset() })
		_ = m.Close()
		cut.Stop()
	}
	stop := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			_ = closers[i]()
		}
	}
	if m != nil {
		// Before the box: the relay carries the connection only while the box
		// lives, and the other side still waits for the last acknowledgement.
		stop()
	}
	if free {
		// Before this returns, for the program may exit then: the other side
		// reads its end, a wrong code's too, from the relay's.
		cut := time.AfterFunc(closeWait, func() { _ = mb.Close() })
		ctx, cancel := context.WithTimeout(context.Background(), closeWait)
		_ = mb.Send(ctx, anonshare.Frame{Kind: anonshare.FrameClose, Body: []byte(anonshare.ReasonFailed)})
		cancel()
		_ = mb.CloseSend()
		cut.Stop()
	}
	if m == nil {
		stop()
	}
	if mb != nil {
		_ = mb.Close()
	}
}

// abandon ends a session that never came up, and is why: the box's word when
// it came first.
func (s *Session) abandon(ctx context.Context, err error) error {
	s.tell(err, "")
	s.end(err)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return s.err
}

// tell makes why this side's end, and sends word to the other side when the
// two paired ("": none). end follows, and frees the box.
func (s *Session) tell(why error, word string) {
	s.mu.Lock()
	box := s.box
	if s.mine == nil {
		s.mine = why
	}
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), closeWait)
	defer cancel()
	if box != nil && word != "" {
		_ = box.SendWord(ctx, []byte(word))
	}
}

// Close ends the session on both sides, once what this side's streams wrote
// went out: the other side reads it, then io.EOF from its Accept. It waits
// seconds at most; half a minute when the network is gone.
func (s *Session) Close() error {
	select {
	case <-s.done:
		<-s.gone
		return nil
	default:
	}
	s.mu.Lock()
	m, open := s.mux, make([]*Stream, 0, len(s.streams))
	for st := range s.streams {
		open = append(open, st)
	}
	s.mu.Unlock()
	for _, st := range open {
		_ = st.Close()
	}
	if m != nil {
		s.say(wordDone, false)
		ctx, cancel := context.WithTimeout(context.Background(), closeWait)
		_ = m.Drain(ctx)
		cancel()
	}
	s.tell(net.ErrClosed, wordDone)
	s.end(net.ErrClosed)
	return nil
}

// Done is closed once the session has ended; Err says why.
func (s *Session) Done() <-chan struct{} { return s.done }

// Err is why the session ended: io.EOF when the other side closed it,
// net.ErrClosed when this side did, else one of this package's errors. nil
// while it lasts.
func (s *Session) Err() error {
	select {
	case <-s.done:
		return s.err
	default:
		return nil
	}
}

// Direct reports whether the session is on a direct path now; else its bytes
// go through the relay. It can change at any time.
func (s *Session) Direct() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn != nil && s.conn.Info().Path != "relayed"
}

// ready waits until the two are connected.
func (s *Session) ready(ctx context.Context) error {
	select {
	case <-s.up:
		return nil
	case <-s.done:
		return s.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// maxName bounds a stream's name, in bytes.
const maxName = 255

var errName = errors.New("a stream's name is at most 255 bytes of UTF-8 text with no control characters")

// checkName refuses what no name holds: a name may end up in a log or on a
// screen, so it moves no cursor and starts no line.
func checkName(name string) error {
	if len(name) > maxName || !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) {
		return errName
	}
	return nil
}

// Open opens a stream to the other side, whose Accept returns it: at once,
// though nothing is written. name says what the stream is for, and the other
// side reads it from Stream.Name: at most 255 bytes of UTF-8 text with no
// control characters, "" included. Streams may share a name. It travels with
// the opening and costs no round trip. After Offer, Open waits for the other
// side to join. A side has at most 1,024 streams it opened open at once
// (ErrStreams).
func (s *Session) Open(ctx context.Context, name string) (*Stream, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	if err := s.ready(ctx); err != nil {
		return nil, err
	}
	select {
	case s.opening <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	ls, err := s.mux.Open(ctx, append(binary.AppendUvarint(nil, s.opened), name...))
	if err == nil {
		s.opened++
	}
	<-s.opening
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errors.Is(err, link.ErrFull) {
		return nil, ErrStreams
	}
	if err != nil { // the connection's end, whatever its words
		<-s.done // lost ends it in wordWait
		return nil, s.err
	}
	st := &Stream{Session: s, name: name, s: ls}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.streams[st] = struct{}{}
	return st, nil
}

// take keeps a stream the other side opened for Accept: its header is its
// number and its name. One whose name this package would refuse is reset, and
// its number (nil in early) holds up no later one.
func (s *Session) take(header []byte, ls *link.Session) {
	if len(header) == 0 {
		s.hear(ls)
		return
	}
	n, size := binary.Uvarint(header)
	if size <= 0 {
		_ = ls.Reset()
		return
	}
	var st *Stream
	if name := string(header[size:]); checkName(name) == nil {
		st = &Stream{Session: s, name: name, s: ls}
	} else {
		_ = ls.Reset()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.early[n] = st; st != nil {
		s.streams[st] = struct{}{}
	}
	close(s.arrived)
	s.arrived = make(chan struct{})
}

// Accept waits for the other side's next stream, in the order it opened
// them, whatever their names. After Offer it waits first for the other side to join. Once the
// session ended it returns Err: io.EOF when the other side closed it.
func (s *Session) Accept(ctx context.Context) (*Stream, error) {
	for {
		s.mu.Lock()
		st, came := s.early[s.next]
		arrived := s.arrived
		if came {
			delete(s.early, s.next)
			s.next++
		}
		s.mu.Unlock()
		if st != nil {
			return st, nil
		}
		if came { // reset by take
			continue
		}
		select {
		case <-arrived:
		case <-s.done:
			return nil, s.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// why is a stream's error err, or why the session ended when that is it.
func (s *Session) why(err error) error {
	if err == nil || err == io.EOF || !errors.Is(err, link.ErrConnClosed) && !errors.Is(err, link.ErrGoAway) {
		return err
	}
	<-s.done // lost ends it in wordWait
	return s.err
}
