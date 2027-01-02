// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package visitor is a browser's end of an nf1 address's direct path
// (spec/BrowserPeer.tla, the page): one RTCPeerConnection to the
// address's agent, each stream its own nf1 session (the address's answer,
// pinned TLS, the proof) on a data channel of it. The connection's SDP
// travels inside a control session, an nf1 session over the relay's
// WebSocket marked as a browser's (client/agent direct_nf1.go; the
// agent's side is client/p2p BrowserDirect). DTLS is transport only. A
// stream keeps its path: a broken one fails to the caller, never re-sent.
// The relayed path is nf1/websocket's Dial; the caller chooses between
// the two. On js/wasm the connection is the browser's own (no WebRTC
// stack is linked); natively there is none unless Config.NewPeer gives
// one (tests).
package visitor

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
)

// DefaultWait is Config.Wait's default: the control session, the SDP
// exchange, ICE, DTLS and SCTP, from Start.
const DefaultWait = 10 * time.Second

// keepalive is the control session's keepalive (an empty signal): the
// relay closes a WebSocket idle both ways.
const keepalive = 60 * time.Second

// gather bounds the gathering of the page's candidates before its offer
// goes (no trickle).
const gather = 3 * time.Second

// The agent's side's wire (client/p2p browserpeer.go, which does not
// build for js/wasm; TestWireIsTheAgents): the control session's first
// byte after the answer, a stream's channel label, one SDP message's
// bound, the largest channel message.
const (
	mark       = 'B'
	dcLabel    = "nf1"
	maxSignal  = 16 << 10
	maxMessage = 64 << 10
)

// ErrNoDirect is the direct path given up, or never there: an answer
// without the browser hint or without a candidate, the agent's connection
// cap, no connection within Config.Wait, the control session or the
// connection ended.
var ErrNoDirect = errors.New("nf1: no browser direct path")

// Peer is the WebRTC port: one peer connection, the offering side.
type Peer interface {
	// Channel makes a data channel labelled label and returns it as a
	// conn at once, before it is open: a write waits for the open, a read
	// for the peer's bytes; both fail once the channel or the connection
	// closed. Close closes the channel.
	Channel(label string) (net.Conn, error)
	// Offer is the offer's SDP, its candidates gathered within gather; a
	// channel was made before it.
	Offer(gather time.Duration) (string, error)
	// Accept takes the agent's answer.
	Accept(answer string) error
	// Close closes the connection and its channels.
	Close() error
}

// hostPeer is a Peer that can say whether the address its connection runs
// to is one the agent's own machine listed (an ICE host candidate). Any
// other is the STUN server's word, or came from a check that crossed it.
type hostPeer interface{ ToHost() bool }

// ToHost reports whether the connection, once up, runs to an address of the
// agent's own machine: a direct path. False: it may be a relay's that
// answered STUN with a port of its own and forwards.
func (d *Direct) ToHost() bool {
	d.mu.Lock()
	p, ok := d.peer.(hostPeer)
	d.mu.Unlock()
	return ok && p.ToHost()
}

// Config is a direct path's settings.
type Config struct {
	// Addr is the address.
	Addr capaddr.Address
	// Wait bounds the path's set-up from Start (0: DefaultWait); past it
	// with no connection the path is given up.
	Wait time.Duration
	// STUN is a STUN server's host:port ("": host candidates only).
	STUN string
	// WS opens a new WebSocket to Addr's relay (GET /nf1/v1, subprotocol
	// nf1.v1) for the control session, each binary message the session's
	// bytes, the rid not yet written. nil: the browser's, to
	// wss://<Addr.Relay>/nf1/v1.
	WS func(ctx context.Context) (net.Conn, error)
	// NewPeer makes the connection; up runs once it is connected, lost
	// when it failed or closed. nil: the browser's RTCPeerConnection
	// (natively none: the path is given up at once).
	NewPeer func(stun string, up, lost func()) (Peer, error)
}

// Direct is one address's direct path from a browser. Safe for
// concurrent use.
type Direct struct {
	cfg      Config
	deadline time.Time     // Start's, plus Wait
	answered chan struct{} // closed once the agent's answer is taken
	done     chan struct{} // closed once the path is given up

	mu    sync.Mutex
	peer  Peer
	ctl   net.Conn
	first net.Conn              // the channel made before the offer, for the first stream
	up    bool                  // the connection came up
	err   error                 // why the path was given up
	open  map[net.Conn]struct{} // its streams' channels, closed with it
}

// Start begins cfg.Addr's direct path: the offer, the control session and the
// agent's answer run on their own goroutine; Open waits for them.
func Start(cfg Config) *Direct {
	if cfg.Wait <= 0 {
		cfg.Wait = DefaultWait
	}
	if cfg.WS == nil {
		cfg.WS = func(ctx context.Context) (net.Conn, error) { return browserWS(ctx, cfg.Addr) }
	}
	if cfg.NewPeer == nil {
		cfg.NewPeer = browserPeer
	}
	d := &Direct{cfg: cfg, deadline: time.Now().Add(cfg.Wait), answered: make(chan struct{}), done: make(chan struct{})}
	go d.run()
	return d
}

// Signalled is closed once the agent's answer is taken: what the path
// still needs (ICE, DTLS, SCTP) runs between the two, off the relay.
func (d *Direct) Signalled() <-chan struct{} { return d.answered }

// Done is closed once the path is given up (Err says why): no stream
// opens on it any more, and its open streams ended or will.
func (d *Direct) Done() <-chan struct{} { return d.done }

// Err is why the path was given up (ErrNoDirect, or wrapping it), nil
// while it is not.
func (d *Direct) Err() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.err
}

// Up reports whether the connection came up: a path given up after it
// was lost, one given up before it never formed.
func (d *Direct) Up() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.up
}

// Close gives the path up: the control session and the connection end,
// and every stream with them.
func (d *Direct) Close() error {
	d.giveUp(ErrNoDirect)
	return nil
}

// giveUp ends the path once.
func (d *Direct) giveUp(why error) {
	d.mu.Lock()
	if d.err != nil {
		d.mu.Unlock()
		return
	}
	if !errors.Is(why, ErrNoDirect) {
		why = errors.Join(ErrNoDirect, why)
	}
	d.err = why
	peer, ctl := d.peer, d.ctl
	open := d.open
	d.open = nil
	close(d.done)
	d.mu.Unlock()
	// A browser closes a connection's channels without an event: each
	// stream's channel is closed here, first, so its reads end, and end
	// in an error (the agent's own close of the stream could read as a
	// clean end).
	for raw := range open {
		_ = raw.Close()
	}
	if ctl != nil {
		_ = ctl.Close()
	}
	if peer != nil {
		_ = peer.Close()
	}
}

func (d *Direct) markUp() {
	d.mu.Lock()
	d.up = true
	d.mu.Unlock()
}

// run sets the path up (CtlOpen, CtlAdmit, Offer at the agent), gives it
// up when no connection came within the bound, and holds the control
// session until it ends.
func (d *Direct) run() {
	up := make(chan struct{})
	var once sync.Once
	peer, err := d.cfg.NewPeer(d.cfg.STUN, func() { once.Do(func() { d.markUp(); close(up) }) }, func() { d.giveUp(ErrNoDirect) })
	if err != nil {
		d.giveUp(err)
		return
	}
	d.mu.Lock()
	if d.err != nil {
		d.mu.Unlock()
		_ = peer.Close()
		return
	}
	d.peer = peer
	d.mu.Unlock()
	ctx, cancel := context.WithDeadline(context.Background(), d.deadline)
	tc, err := d.signal(ctx, peer)
	cancel()
	if err != nil {
		d.giveUp(err)
		return
	}
	close(d.answered)
	// The control session holds the connection: its end ends the path
	// (the agent reaps the connection). An empty signal keeps the
	// WebSocket from the relay's idle close.
	stop := make(chan struct{})
	go func() {
		up := up
		bound := time.NewTimer(time.Until(d.deadline))
		defer bound.Stop()
		t := time.NewTicker(keepalive)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-up:
				up = nil
				bound.Stop()
			case <-bound.C:
				d.giveUp(ErrNoDirect) // no connection within the bound
				return
			case <-t.C:
				if writeSignal(tc, nil) != nil {
					return
				}
			}
		}
	}()
	for {
		if sd, err := readSignal(tc); err != nil || sd != nil {
			break
		}
	}
	close(stop)
	d.giveUp(ErrNoDirect)
}

// signal runs the control session's exchange: the first channel and the
// offer (its candidates gathered), the control session, the agent's
// answer taken.
func (d *Direct) signal(ctx context.Context, peer Peer) (net.Conn, error) {
	// The first stream's channel exists before the offer, so the SDP has
	// the application section.
	first, err := peer.Channel(dcLabel)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.first = first
	d.mu.Unlock()
	offer, err := peer.Offer(gather)
	if err != nil {
		return nil, err
	}
	raw, err := d.cfg.WS(ctx)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	if d.err != nil {
		d.mu.Unlock()
		_ = raw.Close()
		return nil, ErrNoDirect
	}
	d.ctl = raw
	d.mu.Unlock()
	_ = raw.SetDeadline(d.deadline)
	if _, err := raw.Write(d.cfg.Addr.RID[:]); err != nil {
		return nil, err
	}
	hints, err := nf1.ReadAnswer(raw, d.cfg.Addr)
	if err != nil {
		return nil, err
	}
	if !nf1.TakesBrowser(hints) {
		return nil, ErrNoDirect
	}
	if _, err := raw.Write([]byte{mark}); err != nil {
		return nil, err
	}
	tc, err := nf1.ClientTLS(ctx, raw, d.cfg.Addr)
	if err != nil {
		return nil, err
	}
	if err := writeSignal(tc, &sdp{Type: "offer", SDP: offer}); err != nil {
		return nil, err
	}
	answer, err := readSignal(tc)
	if err != nil {
		return nil, err
	}
	// No answer: the agent has no connection to give now. An answer
	// without a candidate names no address to reach the agent at (its UDP
	// is blocked): no pair can form, so the path ends here instead of at
	// the bound.
	if answer == nil || answer.Type != "answer" || !strings.Contains(answer.SDP, "a=candidate:") {
		return nil, ErrNoDirect
	}
	if err := peer.Accept(answer.SDP); err != nil {
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return tc, nil
}

// Open opens a stream on a new data channel: its nf1 session's TLS
// stream to the service (the conn has Reset() error: the channel closed
// under the TLS, no clean end at the peer). It waits for the path's
// set-up; a path given up, then or before, is ErrNoDirect (Err). Another
// error is the stream's own (its handshake refused, the channel closed):
// the path may still serve the next one. first (nil: none) are the stream's
// first bytes, sent right behind the proof (nf1.ClientTLSFirst).
func (d *Direct) Open(ctx context.Context, first []byte) (net.Conn, error) {
	select {
	case <-d.answered:
	case <-d.done:
		return nil, d.Err()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	d.mu.Lock()
	raw, peer := d.first, d.peer
	d.first = nil
	d.mu.Unlock()
	if raw == nil {
		var err error
		if raw, err = peer.Channel(dcLabel); err != nil {
			return nil, d.gone(err)
		}
	}
	d.mu.Lock()
	if d.err != nil {
		d.mu.Unlock()
		_ = raw.Close()
		return nil, d.Err()
	}
	if d.open == nil {
		d.open = map[net.Conn]struct{}{}
	}
	d.open[raw] = struct{}{}
	d.mu.Unlock()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	// The agent writes its answer when the channel opens: the read waits
	// for the connection, which the path's own bound gives up on.
	hints, err := nf1.ReadAnswer(raw, d.cfg.Addr)
	if err == nil {
		err = nf1.CheckKind(hints, false)
	}
	var tc net.Conn
	if err == nil {
		hctx, cancel := context.WithTimeout(ctx, nf1.HandshakeTimeout)
		_ = raw.SetDeadline(time.Now().Add(nf1.HandshakeTimeout))
		tc, err = nf1.ClientTLSFirst(hctx, raw, d.cfg.Addr, first)
		cancel()
	}
	if err != nil {
		d.forget(raw)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, d.gone(err)
	}
	_ = raw.SetDeadline(time.Time{})
	if !stop() {
		d.forget(raw)
		return nil, ctx.Err()
	}
	return &stream{Conn: tc, raw: raw, d: d}, nil
}

// forget closes a stream's channel and drops it from the path's.
func (d *Direct) forget(raw net.Conn) {
	d.mu.Lock()
	delete(d.open, raw)
	d.mu.Unlock()
	_ = raw.Close()
}

// gone is err, or the path's end when it was given up.
func (d *Direct) gone(err error) error {
	if e := d.Err(); e != nil {
		return e
	}
	return err
}

// stream is a direct stream: TLS over its data channel.
type stream struct {
	net.Conn
	raw net.Conn
	d   *Direct
}

// Close ends the stream (TLS's close_notify, then its channel).
func (s *stream) Close() error {
	err := s.Conn.Close()
	s.d.forget(s.raw)
	return err
}

// Reset ends the stream with no close_notify (no clean end at the peer).
func (s *stream) Reset() error {
	s.d.forget(s.raw)
	return nil
}

// sdp is one message of the control session: an SDP offer or answer
// (RTCSessionDescriptionInit).
type sdp struct {
	Type string `json:"type"`
	SDP  string `json:"sdp"`
}

// readSignal reads one SDP message of the control session: u16 length,
// then its JSON; length 0 is none (client/p2p browserpeer.go).
func readSignal(r io.Reader) (*sdp, error) {
	var n [2]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(n[:]))
	if size == 0 {
		return nil, nil
	}
	if size > maxSignal {
		return nil, errors.New("nf1: browser signal too large")
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	var sd sdp
	if err := json.Unmarshal(buf, &sd); err != nil {
		return nil, err
	}
	return &sd, nil
}

// writeSignal writes sd as one SDP message (nil: length 0).
func writeSignal(w io.Writer, sd *sdp) error {
	var buf []byte
	if sd != nil {
		var err error
		if buf, err = json.Marshal(sd); err != nil {
			return err
		}
		if len(buf) > maxSignal {
			return errors.New("nf1: browser signal too large")
		}
	}
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(buf))), buf...)) // #nosec G115 -- bounded above
	return err
}
