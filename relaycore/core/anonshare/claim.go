// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

// The claim of a session on the carrier's own request (spec/ClaimCarrier.tla):
// GET claim (chain: core/relaychain) is a carrier request (serve.go) whose
// ClaimHeader, or a browser's WebSocket subprotocol, carries a Claim in
// place of an end's token. The relay claims and attaches the carrier in one
// step, so the two fail as one, and FrameClaimed, the first frame down, is
// the claim's answer. The Claim's id is the claimer's own and random: a
// claimer whose connection was lost before the answer came asks again with
// it and gets the same end; any other id is told the code is used.

// ClaimHeader carries a carrier request's claim: base64url, unpadded, of
// the Claim's JSON.
const ClaimHeader = "Share-Claim"

// claimProto prefixes the claim offered as a WebSocket subprotocol
// (tokenProto's counterpart).
const claimProto = "nfltr-claim."

// A Client's Dial gets a claim in place of the token: the claim's route,
// this byte, which no token holds, then ClaimHeader's value.
const claimMark = "~"

// Claim is what a claim names: a share by its code's channel and the
// placement the claimer split its code with (At: a claim naming another
// placement than the open's is ErrUsedOrWrong and spends nothing), or a pair
// by its QR's sid.
type Claim struct {
	V       int    `json:"v"`             // RecordVersion
	W       *Wire  `json:"w"`             // the claimer's wire range
	ID      []byte `json:"id"`            // the claim's, 16 random bytes
	SID     []byte `json:"sid,omitempty"` // a pair's
	Channel int    `json:"channel,omitempty"`
	// Resume: the claimer resumes the hop on a chained carrier when the
	// answer says so (resume.go). A field of its own: an app from before it
	// sends ResumeHeader on every claim and reads no such answer.
	Resume bool `json:"resume,omitempty"`
	At
}

// valid: c names one session of kind.
func (c *Claim) valid(kind Kind) bool { return len(c.ID) == 16 && c.names(kind) }

// names is valid but for the id.
func (c *Claim) names(kind Kind) bool {
	if c.W == nil || !c.W.valid() || !c.At.valid() {
		return false
	}
	if kind == KindShare {
		return c.Channel > 0 && c.SID == nil
	}
	return len(c.SID) == 16 && c.Channel == 0 && c.At == (At{})
}

// Whole: c is a share's claim with every field the code's relay reads (a
// relay forwarded it, core/relaychain), its id or, for a claim that has
// none, no id.
func (c *Claim) Whole() bool {
	return c.V == RecordVersion && c.names(KindShare) && (len(c.ID) == 16 || len(c.ID) == 0)
}

// id is c's id, zero for a claim with none.
func (c *Claim) id() (id [16]byte) {
	copy(id[:], c.ID)
	return id
}

// claimAnswer is FrameClaimed's body: the end's token, the session's id,
// the opener's wire range for the claimer's pick, and what the relay's open
// answer says of itself.
type claimAnswer struct {
	SID    []byte    `json:"sid"`
	Token  string    `json:"token"`
	W      *Wire     `json:"w"`
	Signal bool      `json:"signal,omitempty"` // signalling only: the free relay is paused (ErrPaused)
	Month  bool      `json:"month,omitempty"`  // until the month turns (ErrPausedMonth)
	QUIC   int       `json:"quic,omitempty"`   // Rendezvous.QUICPort
	Drain  bool      `json:"drain,omitempty"`  // this relay drains carriers itself (RaceHeader, DrainHeader)
	Alt    []AltPath `json:"alt,omitempty"`
	Park   bool      `json:"park,omitempty"`   // this relay holds a share whose end is paused (park.go)
	Life   int64     `json:"life,omitempty"`   // an app's: it ends so many seconds from now
	Resume bool      `json:"resume,omitempty"` // chained: the code's relay resumes the hop on this claim's carriers (Claim.Resume)
}

// ServeClaim is GET claim: ServeCarrier for the end the request's claim
// makes, its first frame down FrameClaimed. Nothing is claimed for a request
// that cannot become a carrier (no Upgrade, another carrier version), but an
// app's from before this, a POST (OldClaim). claimed
// (nil: none) is told once the session was claimed, not again when its
// claimer asks for a lost answer. It returns when the carrier ends; a
// refusal is RefuseClaim's.
func ServeClaim(w http.ResponseWriter, r *http.Request, rv *Rendezvous, kind Kind, ip netip.Addr, claimed func()) {
	if c, old := OldClaim(w, r, kind); old {
		if c != nil {
			AnswerOldClaim(w, rv, kind, c, ip, claimed)
		}
		return
	}
	ws, ok := upgradeOK(w, r)
	if !ok {
		return
	}
	c, err := ReadClaim(r, kind)
	if err != nil {
		RefuseClaim(w, r, err)
		return
	}
	e, again, err := rv.ClaimEnd(kind, c, ip)
	if err != nil {
		RefuseClaim(w, r, err)
		return
	}
	if claimed != nil && !again {
		claimed()
	}
	first := e.claimedFrame()
	if ws {
		serveWebSocket(w, r, e, first)
		return
	}
	serveUpgrade(w, r, e, first)
}

// claimedFrame is the claim's answer for e.
func (e *RelayEnd) claimedFrame() *Frame {
	f, _ := ClaimedFrame(e.claimAnswer())
	return &f
}

func (e *RelayEnd) claimAnswer() claimAnswer {
	w := e.OpenerWire()
	return claimAnswer{SID: e.b.sid[:], Token: e.Token(), W: &w, Signal: e.Signal(), Month: errors.Is(e.b.sigOnly, ErrPausedMonth), QUIC: e.r.QUICPort, Drain: e.r.Drain, Park: e.b.parks(), Life: e.r.lifeOf(e.b)}
}

// ClaimedFrame is FrameClaimed with the answer v (core/relaychain passes
// the code's relay's on).
func ClaimedFrame(v any) (Frame, error) {
	b, err := json.Marshal(v)
	return Frame{Kind: FrameClaimed, Body: b}, err
}

// ReadClaim is the claim a carrier request brings; ErrUpdate for another
// record version.
func ReadClaim(r *http.Request, kind Kind) (*Claim, error) {
	v := r.Header.Get(ClaimHeader)
	if v == "" {
		v = subprotocol(r, claimProto)
	}
	b, err := base64.RawURLEncoding.DecodeString(v)
	var c Claim
	if err != nil || json.Unmarshal(b, &c) != nil || !c.valid(kind) {
		return nil, updateErr(errRequest.Error())
	}
	if c.V != RecordVersion {
		return nil, ErrUpdate
	}
	return &c, nil
}

// RefuseClaim answers a claim the relay does not take: WriteError's answer,
// or, on a WebSocket, whose browser reads no HTTP answer, an END.
func RefuseClaim(w http.ResponseWriter, r *http.Request, err error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		WriteError(w, err)
		return
	}
	conn, aerr := acceptWebSocket(w, r, wsProtos(false))
	if aerr != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(lingerTime))
	if writeFrameTo(conn, EndFrame(err)) == nil {
		_, _ = io.Copy(io.Discard, conn) // the claimer closes once it read the END
	}
}

// ClaimEnd claims the session c names for its claimer at ip: the claimer's
// end. again: this claim (its id) had claimed it already, and its claimer
// asks for the end it did not hear of; nothing is charged or changed
// (spec/ClaimCarrier.tla Take, NeverBurned, Undisturbed).
func (r *Rendezvous) ClaimEnd(kind Kind, c *Claim, ip netip.Addr) (e *RelayEnd, again bool, err error) {
	if kind == KindPair {
		return r.claimPair([16]byte(c.SID), ip, *c.W, c.id())
	}
	return r.claimChannel(c.Channel, c.At, ip, *c.W, true, c.id())
}

// The claimer's side. claimWait bounds one connection, its answer read;
// after it, or a break, the claim is asked again on another with the same id
// for as long as the relay may hold the end (Handshake: an end not confirmed
// by then is closed).
const claimWait = 15 * time.Second

// blindTries is how many connections a claimer that cannot tell whether its
// request went out opens (a browser), and one a proxy refuses.
const blindTries = 3

// ErrClaimLost is a claim whose connection was lost before the relay's
// answer came, and that no later connection could settle: the code may be
// spent, for this claimer or another.
var ErrClaimLost = errors.New("the connection to the relay was lost while it took the code, and the code may be used up; ask the sender to share again")

// errClaimSilent is a claim's connection that brought no answer in claimWait.
var errClaimSilent = errors.New("the relay did not answer the claim")

// claim claims on the carrier's own request at op ("claim", "chain") and
// returns the mailbox with that carrier up.
func (c *Client) claim(ctx context.Context, kind Kind, op string, in Claim) (*HTTPMailbox, [16]byte, error) {
	var sid [16]byte
	if err := c.wireOK(); err != nil {
		return nil, sid, err
	}
	w := c.Wire.orThis()
	in.V, in.W, in.ID, in.Resume = RecordVersion, &w, c.claimID(), op == opChain
	b, err := json.Marshal(in)
	if err != nil {
		return nil, sid, err
	}
	cred := op + claimMark + base64.RawURLEncoding.EncodeToString(b)
	var sent atomic.Bool // a request went out, so the relay may hold the end for this claim
	start := time.Now()
	for n := 0; ; n++ {
		mb, sid, broke, err := c.claimOnce(ctx, kind, op, cred, &sent)
		switch {
		case err == nil:
			return mb, sid, nil
		case ctx.Err() != nil:
			return nil, sid, ctx.Err()
		case !broke:
			if n > 0 && sent.Load() && errors.Is(err, ErrUsedOrWrong) { // the end is gone, or was never this claim's
				err = fmt.Errorf("%w (%w)", ErrClaimLost, err)
			}
			return nil, sid, err
		}
		if op == opChain && sent.Load() { // as a chained carrier that breaks: the code's relay itself is next (spec/AnonChain Switch)
			return nil, sid, fmt.Errorf("%w (%w)", ErrNoChain, err)
		}
		blind := errors.As(err, new(errRetry)) || inBrowser
		if !sent.Load() && !blind && !errors.Is(err, errClaimSilent) || blind && n+1 >= blindTries {
			return nil, sid, err // nothing was claimed, or as before: this relay is not reached
		}
		if !c.claimAgain(ctx, start, n) {
			if ctx.Err() != nil {
				return nil, sid, ctx.Err()
			}
			return nil, sid, fmt.Errorf("%w (%w)", ErrClaimLost, err)
		}
	}
}

// claimID is the claim's id: ClaimID, else a random one.
func (c *Client) claimID() []byte {
	id := c.ClaimID
	if id == ([16]byte{}) {
		id = NewClaimID()
	}
	return id[:]
}

// claimAgain waits before the claim's next connection, as a carrier's
// reopen does (retry); false: the relay holds no end for it any more, or
// ctx ended.
func (c *Client) claimAgain(ctx context.Context, start time.Time, n int) bool {
	d := retryFirst
	if c.tune != nil && c.tune.retryFirst > 0 {
		d = c.tune.retryFirst
	}
	d = min(d<<min(n, 8), retryMax)
	if time.Since(start)+d > Handshake {
		return false
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// claimOnce is one connection of a claim: the carrier's request with the
// claim, the relay's answer, and the mailbox on that carrier. broke: no
// answer was read, so the claim may be asked again.
func (c *Client) claimOnce(ctx context.Context, kind Kind, op, cred string, sent *atomic.Bool) (mb *HTTPMailbox, sid [16]byte, broke bool, err error) {
	sctx, cancel := context.WithCancel(context.Background()) // the carrier's, which outlives ctx
	stop := context.AfterFunc(ctx, cancel)
	late := time.AfterFunc(claimWait, cancel)
	keep := false
	defer func() {
		if !keep {
			stop()
			if !late.Stop() && err != nil && ctx.Err() == nil { // no answer within claimWait
				broke, err = true, errClaimSilent
			}
			cancel()
		}
	}()
	dctx := httptrace.WithClientTrace(context.WithValue(sctx, oneShotKey{}, true),
		&httptrace.ClientTrace{WroteHeaders: func() { sent.Store(true) }})
	h := &tcpHold{raced: !c.Select}
	own := c.Dial == nil && dialDefault == nil
	var ask atomic.Bool
	dctx = context.WithValue(context.WithValue(dctx, resumeKey{}, true), askedKey{}, &ask)
	if own {
		dctx = context.WithValue(dctx, tcpKey{}, h)
	}
	rwc, up, broke, err := c.dialClaim(dctx, kind, op, cred)
	if err != nil {
		return nil, sid, broke, err
	}
	// a read of the answer ends with the attempt
	drop := context.AfterFunc(sctx, func() { _ = rwc.Close() })
	f, err := ReadFrame(rwc)
	var out claimAnswer
	switch {
	case errors.Is(err, ErrFrame):
	case err != nil:
		broke, err = true, fmt.Errorf("the connection to the relay broke (%w)", err)
	case f.Kind == FrameEnd:
		err = endOf(f.Body)
	case f.Kind != FrameClaimed || json.Unmarshal(f.Body, &out) != nil || len(out.SID) != 16 || out.Token == "" || out.W == nil || !out.W.valid():
		err = ErrUpdate
	}
	if err == nil && (!stop() || !late.Stop() || !drop()) { // the attempt ended as its answer came
		broke, err = true, errClaimSilent
	}
	if err != nil {
		drop()
		_ = rwc.Close()
		return nil, sid, broke, err
	}
	keep = true
	copy(sid[:], out.SID)
	mb = c.mailboxOn(sctx, cancel, kind, out.Token, out.QUIC, out.Drain, out.Drain || out.Resume)
	mb.alt, mb.opener, mb.signal = altPaths(out.Alt), *out.W, pausedOf(out.Signal, out.Month)
	mb.parks, mb.life = out.Park, time.Duration(out.Life)*time.Second
	if op == opChain {
		mb.home = c.homeOf(mb.tok, mb.alt)
	}
	mb.start(rwc, up && own, ask.Load(), h)
	return mb, sid, false, nil
}

// dialClaim opens the claim's carrier: the Client's Dial, else the HTTPS
// stream, then WebSocket past a proxy that strips Upgrade (as dial; no QUIC
// race before the relay named its port). up: it is an Upgrade carrier.
func (c *Client) dialClaim(ctx context.Context, kind Kind, op, cred string) (rwc io.ReadWriteCloser, up, broke bool, err error) {
	d := c.Dial
	if d == nil {
		d = dialDefault
	}
	if d != nil {
		rwc, broke, err = d(ctx, c, kind, cred)
		return rwc, false, broke, err
	}
	rwc, broke, err = DialUpgrade(ctx, c, kind, cred)
	if err == nil || !unswitched(err) || op == opChain || errors.Is(err, ErrUpdate) || errors.As(err, new(errRetry)) {
		return rwc, true, broke, err
	}
	wc, wbroke, werr := DialWebSocket(ctx, c, kind, cred)
	if errors.Is(werr, ErrUpdate) { // a relay without WebSocket: the proxy is the cause
		return nil, false, broke, err
	}
	return wc, false, wbroke, werr
}

// The claim's routes.
const (
	opClaim = "claim"
	opChain = "chain" // to the code's relay through this one (core/relaychain)
)

// credential splits what a Dial is given: the carrier route's op and, for a
// claim, ClaimHeader's value.
func credential(tok string) (op, claim string) {
	if op, v, ok := strings.Cut(tok, claimMark); ok {
		return op, v
	}
	return "carrier", ""
}

// acceptWebSocket switches a WebSocket request (serveWebSocket's).
func acceptWebSocket(w http.ResponseWriter, r *http.Request, protos []string) (net.Conn, error) {
	ws, err := websocket.Accept(hijackHook{w}, r, &websocket.AcceptOptions{
		Subprotocols:       protos,
		InsecureSkipVerify: true, // #nosec G402 -- WebSocket's Origin check, not TLS: no ambient credential: the bearer token or the claim is in the request
	})
	if err != nil {
		return nil, err
	}
	return wsConn{websocket.NetConn(context.Background(), ws, websocket.MessageBinary), ws}, nil
}

// NewClaimID is a random Client.ClaimID.
func NewClaimID() (id [16]byte) {
	_, _ = rand.Read(id[:]) // crypto/rand.Read never returns an error
	return id
}

// ForwardClaim is ServeClaim for a claim this relay carries to the code's
// (core/relaychain): forward claims there and opens a stream that is the
// party's carrier, or answers r itself (nil). The party's connection then
// gets the switch, the answer first, and is returned with what the party
// sent behind its request still to be read (rd); nil: nothing to carry.
func ForwardClaim(w http.ResponseWriter, r *http.Request, forward func(c *Claim) (stream io.Closer, first Frame)) (conn net.Conn, rd io.Reader, stream io.Closer) {
	ws, ok := upgradeOK(w, r)
	if !ok {
		return nil, nil, nil
	}
	if ws { // no chained carrier on WebSocket: the claimer goes to the code's relay
		RefuseClaim(w, r, ErrUpdate)
		return nil, nil, nil
	}
	c, err := ReadClaim(r, KindShare)
	if err != nil {
		WriteError(w, err)
		return nil, nil, nil
	}
	s, first := forward(c)
	if s == nil {
		return nil, nil, nil
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		_ = s.Close()
		WriteError(w, errNoCarrier)
		return nil, nil, nil
	}
	_ = conn.SetDeadline(time.Now().Add(lingerTime))
	if _, err = io.WriteString(conn, switched); err == nil {
		err = writeFrameTo(conn, first)
	}
	if err != nil {
		_ = conn.Close()
		_ = s.Close()
		return nil, nil, nil
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, brw.Reader, s
}
