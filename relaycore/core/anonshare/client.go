// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/carriage"
	"github.com/nfltr/nfltr/relay/proto/wire/tlsbatch"
	"github.com/nfltr/nfltr/relaycore/platform/readahead"
)

// Client is a party's HTTP client of the relay's mailbox: open is JSON,
// the frames go both ways on one
// upgraded connection, which a
// claimer's claim opens (claim.go).
type Client struct {
	HTTP *http.Client // nil: http.DefaultClient
	Base string       // the relay, e.g. "https://nfltr.xyz"
	// Dial opens each carrier, that one alone (DialUpgrade, DialWebSocket);
	// nil: QUIC raced against the HTTPS stream, then WebSocket (dial).
	Dial func(ctx context.Context, c *Client, kind Kind, tok string) (rwc io.ReadWriteCloser, broke bool, err error)
	// Dialed, when set, is told each carrier dial's outcome (broke and err
	// as Dial's) without replacing the ladder Dial would (a party that
	// tells its person its own connection is down, nfltr's receiver).
	Dialed func(broke bool, err error)
	// Select starts each carrier to a relay that drains carriers on the
	// HTTPS stream alone and migrates it once to QUIC, by the takeover,
	// when the path is measured bad (spec/AnonCarrier.tla
	// Select): on a clean path TCP is faster and costs the relay less CPU.
	// Off: QUIC raced against the HTTPS stream (the race), as before.
	Select bool
	// Moved, when set, is told why a Select carrier migrated to QUIC, once
	// a mailbox.
	Moved func(why string)
	// At is a share's code placement, sent with its open and its claim:
	// the relay spends the share's single attempt only on a claim naming
	// the open's (spec/CodeJoin.tla). Zero: none sent (the wire before it).
	At At

	// App says at a share's open that an app without an account opens it
	// (send/peer): the relay holds it to the apps' part (apps.go) and
	// refuses it with ErrAppsFull past it. A relay before it opens it as any
	// share.
	App bool

	// Wire is the wire range this client says it speaks at open and claim
	// (zero: ThisWire; a test plays another build with it).
	Wire Wire
	// MinWire is the signed relay list's min_app_wire (0: none): a Wire
	// that tops out below it is ErrUpdate before any request.
	MinWire int
	// Pin is the relay's identity key as the signed relay list pins it
	// (relaylist.Relay.Pin; "": none, a relay on no list): every answer,
	// on the HTTPS stream and on QUIC, must carry the relay's proof of it
	// for its connection, else relaylist.ErrPin (proof.go).
	Pin string
	// HomeBase and HomePin are the code's relay (At) as the caller's own
	// signed list names it: a chained claim's mailbox moves its carrier
	// there when the one through Base breaks. "": it does not
	// move. What the relay at Base says of that relay is never dialled.
	HomeBase, HomePin string
	// ClaimID is the claims' id (zero: a random one each): a caller that
	// claims one code through several relays, one after the other, gives
	// each Client the same (NewClaimID), so a claim whose answer was lost at
	// one of them is still this caller's at the next.
	ClaimID [16]byte

	// Net, when set, is the device's network: at a change of it that moves
	// the route to the relay the mailbox opens its next carrier at once
	// (network.go). nil: a carrier that died with its network is noticed by
	// its silence only.
	Net Network

	at     atomic.Pointer[netip.AddrPort] // the relay's address, as this Client's last connection had it (source)
	tune   *tune                          // a test's own (nil: none)
	h1once sync.Once
	h1     *http.Client // HTTP, HTTP/1.1 only, no keep-alive: opens, claims and each carrier (carrierHTTP)
	h1race bool         // h1's dials take part in a carrier race (raced)
}

// Open opens a session of kind for bytes (0: not said; the relay refuses
// a share over its cap or the day's budget before any byte); the Mailbox
// is an *HTTPMailbox. A share's code number is its Channel at this relay's
// listed id (relaylist.List.Number).
func (c *Client) Open(ctx context.Context, kind Kind, bytes int64) (Opened, error) {
	return c.OpenPass(ctx, kind, bytes, nil, [16]byte{})
}

// OpenPass is Open with a Plus pass (nil: none) for share, the share's
// id: random, and the same on every retry of the share (at any relay), so
// a retry never spends a second pass. A refused pass is ErrPass
// (errors.Is) with the relay's reason, and nothing was opened; an issuer
// that did not answer is ErrIssuerDown: nothing was opened, keep the pass.
// A share without a pass while the free relay is paused opens for
// signalling only (its mailbox's Signal): it goes direct or ends with
// ErrPaused, which every listed relay says the same, so do not try the
// next.
func (c *Client) OpenPass(ctx context.Context, kind Kind, bytes int64, pass []byte, share [16]byte) (Opened, error) {
	var out struct {
		SID     []byte    `json:"sid"`
		Channel int       `json:"channel"`
		Expires time.Time `json:"expires"`
		Token   string    `json:"token"`
		Alt     []AltPath `json:"alt"`
		QUIC    int       `json:"quic"`
		Drain   bool      `json:"drain"`
		Signal  bool      `json:"signal"`
		Month   bool      `json:"month"`
		Park    bool      `json:"park"`
		Life    int64     `json:"life"`
	}
	if err := c.wireOK(); err != nil {
		return Opened{}, err
	}
	in := map[string]any{"v": RecordVersion, "w": c.Wire.orThis()}
	if bytes > 0 {
		in["bytes"] = bytes
	}
	if len(pass) > 0 {
		set, err := carriage.Encode([]carriage.Token{{Type: carriage.PlusPass, Bytes: pass}})
		if err != nil {
			return Opened{}, fmt.Errorf("the Plus pass cannot be sent (%w); drop it and share without it", err)
		}
		in["tokens"], in["share"] = set, share[:]
	}
	if kind == KindShare && c.At != (At{}) {
		in["relay"], in["digits"] = c.At.Relay, c.At.Digits
	}
	if kind == KindShare && c.App {
		in["app"] = true
	}
	if err := c.call(ctx, kind, "open", in, &out); err != nil {
		return Opened{}, err
	}
	if len(out.SID) != 16 {
		return Opened{}, fmt.Errorf("the relay at %s answered open without a session id; is it an nfltr relay?", c.Base)
	}
	mb := c.mailbox(kind, out.Token, out.QUIC, out.Drain)
	mb.alt, mb.signal, mb.parks = altPaths(out.Alt), pausedOf(out.Signal, out.Month), out.Park
	mb.life = time.Duration(out.Life) * time.Second
	o := Opened{Channel: out.Channel, Expires: out.Expires, Mailbox: mb, Signal: out.Signal}
	copy(o.SID[:], out.SID)
	return o, nil
}

// ClaimSID claims the pair session sid (the QR); a share is claimed by
// its channel only (ClaimChannel).
func (c *Client) ClaimSID(ctx context.Context, sid [16]byte) (*HTTPMailbox, error) {
	mb, _, err := c.claim(ctx, KindPair, opClaim, Claim{SID: sid[:]})
	return mb, err
}

// ClaimChannel claims a share by its code's channel, split with c.At,
// and returns its sid. ErrUsedOrWrong: no share there opened with c.At,
// or it was claimed (a wrong split spends nothing: try the next one).
func (c *Client) ClaimChannel(ctx context.Context, channel int) (*HTTPMailbox, [16]byte, error) {
	return c.claim(ctx, KindShare, opClaim, Claim{Channel: channel, At: c.At}) // At: the split this claim assumed
}

// wireOK refuses, before any request, a client whose range tops out below
// the relay list's min_app_wire (spec/WireVersion.tla Open, Claim).
func (c *Client) wireOK() error {
	if c.Wire.orThis().Hi < c.MinWire {
		return ErrUpdate
	}
	return nil
}

// ErrNoChain is a ClaimVia the relay did not carry to the code's relay
// (a relay without chaining, or one that cannot reach that relay right
// now), or whose answer from there was lost: claim at the code's relay
// (ClaimChannel on a Client of its URL, with the same ClaimID).
var ErrNoChain = errors.New("this relay does not carry the share to the code's relay; nfltr claims it at the code's relay")

// ClaimVia is ClaimChannel through c.Base, any listed relay (the party's
// nearest or least loaded), when c.At names another relay as the code's:
// c.Base carries the claim and the carrier to the code's relay
// (core/relaychain): the frames are the same sealed records end to end.
// ErrNoChain: claim at the code's relay.
func (c *Client) ClaimVia(ctx context.Context, channel int) (*HTTPMailbox, [16]byte, error) {
	if c.At == (At{}) {
		return nil, [16]byte{}, fmt.Errorf("%w (no code relay: Client.At)", ErrNoChain)
	}
	if inBrowser { // its WebSocket is not carried on (ForwardClaim)
		return nil, [16]byte{}, fmt.Errorf("%w (a browser's connection is not carried)", ErrNoChain)
	}
	mb, sid, err := c.claim(ctx, KindShare, opChain, Claim{Channel: channel, At: c.At})
	if errors.As(err, new(errRetry)) {
		err = fmt.Errorf("%w (%v)", ErrNoChain, err)
	}
	return mb, sid, err
}

// homeOf is the relay a chained claim's mailbox switches its carrier to
// when the one through c breaks (spec/AnonChain Switch): the code's relay
// itself, as the caller's list names it (HomeBase, proved by HomePin), with
// the same token (home takes its own "<home>." prefix); nil: tok is not
// chained, home offered no relay (AltRelay) or the caller named none. The
// offer says only that home takes the move: its URL came through the entry
// relay, which could name any host and be sent the token there.
func (c *Client) homeOf(tok string, alt []AltPath) *Client {
	if !strings.Contains(tok, ".") || c.HomeBase == "" {
		return nil
	}
	for _, p := range alt {
		if p.Kind == AltRelay {
			h := &Client{HTTP: c.HTTP, Base: c.HomeBase, Pin: c.HomePin, Dial: c.Dial, Dialed: c.Dialed, Wire: c.Wire, MinWire: c.MinWire, At: c.At, Net: c.Net, tune: c.tune}
			h.at.Store(c.at.Load()) // until it connects: the route to one relay is mostly the other's
			return h
		}
	}
	return nil
}

func (c *Client) url(kind Kind, op string) string {
	return strings.TrimSuffix(c.Base, "/") + "/" + string(kind) + "/v1/" + op
}

// do sends an open or claim on its own connection (carrierHTTP), closed
// once answered. The carrier dials its own too: a race's TCP side
// is claimed at its dial (raced), so one race holds one carrier
// (spec/AnonCarrier.tla, TestRaceOneCarrier).
func (c *Client) do(req *http.Request) (*http.Response, error) {
	req = req.WithContext(context.WithValue(c.atRelay(req.Context()), oneShotKey{}, true))
	return c.carrierHTTP().Do(req) // #nosec G704 -- the relay the caller chose (Client.Base)
}

func (c *Client) call(ctx context.Context, kind Kind, op string, in, out any) error {
	var body io.Reader = http.NoBody
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url(kind, op), body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if inBrowser { // the page's fetch follows redirects itself (relaytrust.Client cannot see them)
		req.Header.Set("js.fetch:redirect", "error")
	}
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	defer func() { _, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10)) }() // read to EOF: the connection stays for the carrier
	if err := statusErr(resp); err != nil {
		return err
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(out)
}

// errRetry is a refusal without a relay notice (a proxy's 502 while the
// relay restarts): the stream is reopened like a broken one.
type errRetry struct{ status int }

func (e errRetry) Error() string {
	return fmt.Sprintf("the relay answered HTTP %d without a share notice (a proxy in front of it?); check the relay address", e.status)
}

// statusErr maps a refusal's {"notice": n, "error": text} back to the
// package's error by its notice; the HTTP status is never read for meaning
// (freeze precondition: no protocol signal in headers or status).
func statusErr(resp *http.Response) error {
	if resp.StatusCode/100 == 2 {
		return nil
	}
	var e struct {
		Notice *Notice `json:"notice"`
		Error  string  `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&e)
	if e.Notice == nil {
		return errRetry{resp.StatusCode}
	}
	err := errOf(*e.Notice, e.Error)
	if *e.Notice == NoticeCap && e.Error == "" {
		err = ErrBudget
	}
	return err
}

func (c *Client) mailbox(kind Kind, tok string, quicPort int, rdrain bool) *HTTPMailbox {
	sctx, cancel := context.WithCancel(context.Background())
	return c.mailboxOn(sctx, cancel, kind, tok, quicPort, rdrain, rdrain)
}

// mailboxOn is mailbox whose life is sctx, ended by cancel; resume: its
// relay resumes the hop (resume.go; a chained claim's, which says no drain,
// too).
func (c *Client) mailboxOn(sctx context.Context, cancel context.CancelFunc, kind Kind, tok string, quicPort int, rdrain, resume bool) *HTTPMailbox {
	sctx = context.WithValue(sctx, resumeKey{}, resume)
	m := &HTTPMailbox{kind: kind, tok: tok, quicPort: quicPort, rdrain: rdrain, sel: c.Select && rdrain, quicc: make(chan struct{}), noquicc: make(chan struct{}), sctx: sctx, cancel: cancel,
		ssem: make(chan struct{}, 1), frames: make(chan Frame), ended: make(chan struct{}), upd: make(chan struct{}), gch: make(chan struct{}),
		ackc: make(chan struct{}, 1), gap: make(chan struct{}),
		boundc: make(chan struct{})}
	m.nctx, m.nend = context.WithCancel(sctx)
	m.pause.over = make(chan struct{})
	m.pause.answer = make(chan error, 1)
	m.pause.woke = make(chan struct{}, 1)
	m.pause.turn = make(chan struct{}, 1)
	m.heard.Store(time.Now().UnixNano()) // the relay just answered the open or the claim
	m.cp.Store(c)
	return m
}

// client is the Client the mailbox's carriers dial now (toHome changes it
// while a leftover QUIC dial or the spare loop may read it).
func (m *HTTPMailbox) client() *Client { return m.cp.Load() }

// toHome moves a chained mailbox's next carriers to the code's relay
// itself (spec/AnonChain Switch); false: not chained, or a relay of its own
// QUIC port.
func (m *HTTPMailbox) toHome() bool {
	h := m.home
	if h == nil || m.quicPort != 0 {
		return false
	}
	m.cp.Store(h)
	m.home = nil
	return true
}

// OpenerWire is the opener's wire range a claim answered (zero: an
// opener's own mailbox: ThisWire).
func (m *HTTPMailbox) OpenerWire() Wire { return m.opener }

// QUIC is closed once a carrier of this end ran over QUIC (the race won by
// QUIC, or Select's migration).
func (m *HTTPMailbox) QUIC() <-chan struct{} { return m.quicc }

// NoQUIC is closed once a Select carrier of this end, its path measured
// bad, could not reach QUIC (the dial failed: UDP blocked on the path), so
// the share goes at what TCP gives; QUIC closes too if a later dial gets
// through. A product shows it as a slow network.
func (m *HTTPMailbox) NoQUIC() <-chan struct{} { return m.noquicc }

// tcpKey's value, a *tcpHold, in a carrier dial's context: Select's dial,
// or a race's TCP side (raced: no SelectHeader); the HTTPS stream's
// connection is kept for its measurement (selectLoop, rerace).
type tcpKey struct{}

type tcpHold struct {
	conn  atomic.Pointer[net.Conn]
	raced bool
}

// Life is how long the relay lets this box of an app live from its claim, as
// it said at the open or the claim; 0: it has no end of its own.
func (m *HTTPMailbox) Life() time.Duration { return m.life }

// Signal is whether the relay carries this share's signalling only (the
// free relay paused): the files go direct, else the share ends with
// ErrPaused.
func (m *HTTPMailbox) Signal() bool { return m.signal != nil }

// Paused is why the relay carries this share's signalling only: ErrPaused,
// ErrPausedMonth (nil: it carries the share).
func (m *HTTPMailbox) Paused() error { return m.signal }

// pausedOf is an open's or claim's answer as Paused.
func pausedOf(signal, month bool) error {
	switch {
	case !signal:
		return nil
	case month:
		return ErrPausedMonth
	}
	return ErrPaused
}

// carrierHTTP is c.HTTP speaking HTTP/1.1 only (Upgrade is HTTP/1.1's; Go
// would take HTTP/2 to a relay that offers it): its *http.Transport cloned
// with HTTP/1 alone and without keep-alive, so every carrier dials its own
// connection, a race's side (raced), never a pooled one, and an open's or
// claim's (do) is closed once answered (a pooled one idled at the relay
// where the caller's CloseIdleConnections never reaches this clone:
// TestOpenClaimKeepNoConnection); else (a browser, a caller's own
// RoundTripper) c.HTTP as it is (h1Client). No redirect is followed
// (relaytrust.Client): a pass, a code and an end's token go to Base only.
func (c *Client) carrierHTTP() *http.Client {
	c.h1once.Do(func() {
		c.h1 = h1Client(c.HTTP, inBrowser)
		c.h1race = c.h1 != c.HTTP && c.h1 != http.DefaultClient // h1Client's own Transport: its dials are raced
		if c.h1race {
			c.h1.Transport.(*http.Transport).DisableKeepAlives = true // h1Client's own clone
		}
		if c.Pin != "" { // the relay proves its identity key on each connection first (proof.go)
			h := *c.h1
			if tr, ok := h.Transport.(*http.Transport); ok && c.h1race && tr.DialTLSContext != nil {
				tr = tr.Clone()
				tr.DialTLSContext = c.provedDial(tr.DialTLSContext)
				h.Transport = tr
			} else {
				h.Transport = refusedRT{c}
			}
			c.h1 = &h
		}
		c.h1 = relaytrust.Client(c.h1) // after h1race, which compares it
	})
	return c.h1
}

// h1Client is carrierHTTP's client for hc (nil: http.DefaultClient). In a
// browser (js/wasm) hc stays as it is: Go's Transport there takes fetch
// only without a dialer of its own, a page has no sockets to dial, and the
// carrier is the browser's WebSocket (ws_dial_js.go), not an Upgrade.
func h1Client(hc *http.Client, browser bool) *http.Client {
	if hc == nil {
		hc = http.DefaultClient
	}
	if browser {
		return hc
	}
	rt := hc.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	tr, ok := rt.(*http.Transport) // cloned below, never changed
	if !ok {
		return hc
	}
	tr = tr.Clone()
	dial := tr.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext // what a Transport without one uses
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if c, err = raced(ctx, c, err); err != nil {
			return nil, err
		}
		// As the relay's side: a pool carrier recovering a loss holds
		// back NotsentLowat of records, not its autotuned send buffer.
		limitUnsent(c)
		if h, ok := ctx.Value(tcpKey{}).(*tcpHold); ok { // Select measures this connection (selectLoop)
			h.conn.Store(&c)
		}
		return readahead.New(c), nil // TLS reads whole segments: the kernel grows the window (readahead)
	}
	tr.Protocols = new(http.Protocols)
	tr.Protocols.SetHTTP1(true)
	if tr.TLSClientConfig != nil { // ALPN offers what the config names (a clone of http.DefaultTransport names h2): a relay would pick it
		tc := tr.TLSClientConfig.Clone()
		tc.NextProtos = []string{"http/1.1"}
		tr.TLSClientConfig = tc
	}
	if tr.DialTLSContext == nil { // a caller's own TLS dialer stays
		tr.DialTLSContext = hedged(batchedTLS(tr.DialContext, tr.TLSClientConfig, tr.TLSHandshakeTimeout))
	} else if own := tr.DialTLSContext; own != nil { // raced
		tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := own(ctx, network, addr)
			return raced(ctx, c, err)
		}
	}
	h := *hc
	h.Transport = tr
	return &h
}

// oneShotKey marks the dials of an open or a claim: requests made once,
// where a carrier that breaks is opened again.
type oneShotKey struct{}

// A one-shot request's connection that is not up after hedgeAfter gets
// another beside it, hedgeConns in all. TCP that lost its SYN waits 3 s,
// then 6 s, for each packet lost after it (RFC 6298, 5.7), so two or three
// losses outlast the handshake's bound; a new connection is up in two round
// trips. hedgeAfter is past a SYN's one resend (1 s) and a far relay's.
const (
	hedgeAfter = 2 * time.Second
	hedgeConns = 3
)

// hedged is dial for a one-shot request (oneShotKey) raced against a stuck
// connection, as RFC 8305 races addresses: the first one up is used, the
// others are closed, and nothing was sent on them past the handshake. A
// dial that fails with no other under way ends it at once, as dial would.
func hedged(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if ctx.Value(oneShotKey{}) == nil {
			return dial(ctx, network, addr)
		}
		ctx, stop := context.WithCancel(ctx)
		type up struct {
			conn net.Conn
			err  error
		}
		ups := make(chan up, hedgeConns)
		running := 0
		start := func() {
			running++
			go func() {
				c, err := dial(ctx, network, addr)
				ups <- up{c, err}
			}()
		}
		defer func() { // the others end, and one that came up meanwhile closes
			stop()
			if running == 0 {
				return
			}
			go func() {
				for range running {
					if u := <-ups; u.err == nil {
						_ = u.conn.Close()
					}
				}
			}()
		}()
		start()
		next := time.NewTicker(hedgeAfter)
		defer next.Stop()
		for conns := 1; ; {
			select {
			case u := <-ups:
				running--
				if u.err == nil || running == 0 {
					return u.conn, u.err
				}
			case <-next.C:
				if conns < hedgeConns {
					conns++
					start()
				}
			}
		}
	}
}

// batchedTLS dials a carrier's TLS with batched writes (tlsbatch): a
// frame's records (a 64 KiB REC is five) leave in one write on the socket,
// not one each, as the relay's side does. The bytes on the wire are the
// same; only how the kernel is handed them differs. cfg and timeout are
// the Transport's (a Transport with DialTLSContext ignores both itself).
func batchedTLS(dial func(context.Context, string, string) (net.Conn, error), cfg *tls.Config, timeout time.Duration) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		tc := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}} // crypto/tls's default minimum, named
		if cfg != nil {
			tc = cfg.Clone()
		}
		if tc.ServerName == "" {
			if h, _, err := net.SplitHostPort(addr); err == nil {
				tc.ServerName = h
			}
		}
		if timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
		bc := tlsbatch.Client(conn, tc)
		if err := bc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return bc, nil
	}
}

// errMailboxClosed is a Send or Recv after Close.
var errMailboxClosed = errors.New("this side closed the share")

// errCarrierGone is a carrier that broke and did not come back for Abandon.
var errCarrierGone = errors.New("the connection to the relay broke and did not come back within a minute; nothing more will arrive; ask the sender to share again")

// errGoneWhileAway is a reopened carrier the relay no longer knows: the
// share ended while the connection was down.
var errGoneWhileAway = errors.New("the share ended while the connection to the relay was down; ask the sender to share again")

// errNotSwitched is a carrier answer that neither switched nor carries
// the relay's notice: a proxy in front of the relay (one that strips
// Upgrade answers 200), not an old nfltr.
type errNotSwitched struct{ status int }

func (e errNotSwitched) Error() string {
	return fmt.Sprintf("the relay's answer (HTTP %d) did not switch to the share stream on any carrier (QUIC, the HTTPS stream, WebSocket): a proxy in front of the relay holds it back; check the relay address, or share from a network without that proxy", e.status)
}

// errNoUpgrade is a relay (or a proxy before it) that switched the
// carrier to another protocol.
var errNoUpgrade = errors.New("the relay did not switch to the share stream (a proxy in front of it, or not a relay at that address); check the relay address, or use another network")

// Reopening a broken carrier: the first after retryFirst, doubling to
// retryMax, for at most Abandon (the relay closes a share whose end has
// had no carrier that long).
var (
	retryFirst = 250 * time.Millisecond
	retryMax   = 4 * time.Second
)

// HTTPMailbox is one party's end over the carrier:
// one HTTP/1.1 connection
// upgraded to a raw stream of frames both ways. Send writes a frame into
// it (blocking while TCP's window is shut: the relay reads the next only
// once the box has room), Recv reads the next off it. A carrier that
// breaks (not a relay refusal), or carries nothing for 3 relay pings, is
// reopened with the same token. To a relay that drains carriers ("drain")
// the reopen resumes the hop (resume.go): nothing in flight is lost, and
// it is not counted. Elsewhere it is counted (Reconnects): what was in it
// is lost, and the Conn resends; with no Conn on it (a raw consumer) once
// a REC went either way, Recv and every Send but a CLOSE's fail from there
// ("frames were lost when the connection to the relay was cut"): never a
// silent gap in its data. Close ends it; call it when done.
type HTTPMailbox struct {
	cp       atomic.Pointer[Client] // the Client its carriers dial (client, toHome)
	kind     Kind
	tok      string
	quicPort int            // the relay's share carriers' UDP port it named (0: Base's port)
	alt      []AltPath      // the relay's offers (AltPaths); set before the mailbox is handed out
	claimed  *clientCarrier // the carrier the claim came up on, run's first (start)
	home     *Client        // a chained claim's: the code's relay itself (homeOf); run's after the hand-out
	opener   Wire           // a claimed mailbox's: the opener's wire range the claim answered
	signal   error          // Paused: the open's or claim's "signal": the relay carries signalling only (ErrPaused)
	sctx     context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	once     sync.Once
	// sel: Client.Select to a relay that drains (the takeover moves the
	// carrier): the HTTPS stream alone until moved (dialSelect); bad: the
	// path was measured bad (selectLoop), why its words; moved: a carrier
	// of this end ran over QUIC, quicc closed then (QUIC)
	sel    bool
	bad    atomic.Bool
	why    atomic.Pointer[string]
	moved  atomic.Bool
	noQUIC atomic.Bool // noquicc closed
	// quicUp: a race's QUIC session reached the relay after TCP won it;
	// quicFirst: rerace cut a TCP carrier for QUIC, so each later race
	// waits for QUIC (TCP only once QUIC failed)
	quicUp    atomic.Bool
	quicFirst atomic.Bool
	recut     atomic.Bool // rerace cut the carrier: run reconnects to the same relay, not home
	quicc     chan struct{}
	// noquicc is closed once Select measured the path bad and its QUIC
	// dial failed (NoQUIC)
	noquicc chan struct{}
	rdrain  bool // the relay drains carriers itself (open's or claim's "drain"): a race is decided at the answer (RaceHeader), a spare QUIC session takes the end over while the carrier flows (takeover); without it no takeover (the spare is closed)

	cmu  sync.Mutex
	cur  *clientCarrier // nil while (re)connecting
	upd  chan struct{}  // closed when cur or ferr changes
	ferr error          // the carrier is gone for good; set before ended closes

	ssem chan struct{} // the send lock (Send, CloseSend, drain): a channel, so drain gives up on a dead carrier (lockSend)
	serr error         // sticky: this side's sending ended

	closing atomic.Bool           // CLOSE sent: frames are dropped until the relay's END
	closeF  atomic.Pointer[Frame] // the CLOSE sent: written again into each reopened carrier
	closeN  atomic.Int32          // the carriers the CLOSE was written into (awaitEnd)
	resends atomic.Bool           // a Conn reads it (newConn): it resends what an unresumed cut loses; without one such a cut after a REC (recs, recSent) closes gap
	recSent atomic.Bool           // a REC was sent
	gap     chan struct{}         // closed (gapOnce): an unresumed cut lost a raw consumer's data; Recv and Send but a CLOSE's fail with errHopGap
	gapOnce sync.Once
	recs    atomic.Bool // a REC came: both handshakes are over, the Conn resends what a switch loses (offerSpare)
	frames  chan Frame
	ended   chan struct{} // closed with ferr set: Recv returns it
	heard   atomic.Int64  // when the relay's last bytes came on a carrier (Heard; UnixNano)

	bindKept  atomic.Bool   // the BIND went on a carrier that resumes (BindAhead)
	boundc    chan struct{} // closed (boundOnce) at the relay's NoticeBound (Bind)
	boundOnce sync.Once

	// abandoned: a QUIC carrier's request went out and its answer was not
	// read (useQUIC): counted as a break at the next carrier (run)
	abandoned atomic.Bool

	qmu    sync.Mutex
	spare  *quicStream        // a QUIC session up after TCP won the race (offerSpare)
	next   *clientCarrier     // a takeover's answered carrier: the reconnect after the drain takes it (dialUpgrade)
	tkDone chan struct{}      // closed when the takeover in flight ended (nil: none)
	tkStop context.CancelFunc // gives the takeover in flight up
	// retrying: a spareLoop runs (one at a time)
	retrying atomic.Bool

	// backlog: the frames a drained carrier read that the consumer had not
	// taken yet, delivered before the next carrier's (run's goroutine
	// only); at most what the relay wrote on it before it read DRAIN.
	backlog []Frame

	// the device's network (network.go): nctx ends at a change that moved
	// the route, nsrc is where the carriers of nctx leave from (zero: not
	// known, or no route), renet: a change since run looked
	nmu   sync.Mutex
	nctx  context.Context
	nend  context.CancelFunc
	nsrc  netip.Addr
	renet atomic.Bool

	// the other end's carriers as the relay tells them (spec/ShareGone.tla
	// view, t): pt runs while told detached (nil: told attached, or
	// nothing on this carrier yet), pgen discards a timer stopped too
	// late, pc is the carrier read, left: pt fired (ErrPeerLeft)
	pmu  sync.Mutex
	pt   *time.Timer
	pgen uint64
	pc   *clientCarrier
	pdet bool // what c said last
	left atomic.Bool

	parks bool          // the relay's word: it holds a share whose end is paused
	life  time.Duration // the relay's word: how long an app's box lives from its claim (Life)
	pause parkState     // this side's pause and the other's (park_client.go)
	words wordKeep      // the sealed words sent, for a carrier without the hop's resume

	gmu sync.Mutex
	gen uint64        // carriers that broke
	gch chan struct{} // closed at the next break

	// the hop's resume (resume.go; rdrain): what this side wrote, kept
	// until the relay's ACK; the frames read off the carriers; the last
	// ACK written; the reader asking the carrier's pinger for an ACK
	hout   hopOut
	hin    atomic.Uint64
	hsent  atomic.Uint64
	hbytes atomic.Int64 // the bytes taken since the reader last asked for an ACK (took)
	ackc   chan struct{}
}

// clientCarrier is one upgraded connection.
// chanLock is a mutex on a channel (make(chanLock, 1)): a goroutine waiting
// for it while the holder's write waits on QUIC's flow control is blocked
// on a channel, which a testing/synctest bubble counts as durable, so the
// bubble's clock (the ACK timers that free the write) runs.
type chanLock chan struct{}

func (l chanLock) Lock()   { l <- struct{}{} }
func (l chanLock) Unlock() { <-l }

func (l chanLock) TryLock() bool {
	select {
	case l <- struct{}{}:
		return true
	default:
		return false
	}
}

type clientCarrier struct {
	stop context.CancelFunc // nil, or its request's context (raceCarrier)
	quic bool               // over QUIC
	sel  chan struct{}      // Select's TCP carrier: the relay's NoticeMigrate (selectLoop); nil: none
	rwc  io.ReadWriteCloser
	wmu  chanLock // w: Send, the pings
	w    *bufio.Writer
	once sync.Once
	dead chan struct{} // closed by kill
	// drained: this party's DRAIN went out on it (HTTPMailbox.drain),
	// then drainc closed (a reader waiting on the consumer keeps reading)
	drained atomic.Bool
	drainc  chan struct{}
	// resume: the hop's resume (resume.go): its first frame up is FROM,
	// the relay's down too (from: read; skip: the resent frames this side
	// has, still to come)
	resume bool
	from   bool
	skip   uint64
	asks   bool // not resumed: the relay's NoticeWords comes first, then the words it lacks go again (wordsAt)
}

// newCarrier is m's carrier over rwc (an upgraded connection's frames).
func (m *HTTPMailbox) newCarrier(rwc io.ReadWriteCloser, quic bool) *clientCarrier {
	if tn := m.client().tune; tn != nil && tn.fault != nil {
		rwc = tn.fault(m.tok, rwc, quic)
	}
	return &clientCarrier{rwc: rwc, wmu: make(chanLock, 1), w: bufio.NewWriterSize(rwc, sendFrame), dead: make(chan struct{}), drainc: make(chan struct{}), quic: quic, resume: resumeOn(m.sctx)}
}

// errDrainedEnd is a drained carrier's clean end: nothing on it was lost.
var errDrainedEnd = errors.New("anonshare: the drained carrier ended")

// drain hands carrier c over to the spare QUIC session without losing a
// frame either way (spec/CarrierDrain.tla Takeover; a raw mailbox consumer
// has no record layer to resend one): from the send lock on, no Send
// writes into c (they wait for the next carrier); DRAIN is c's last frame;
// the relay reads c to it and closes c after the frame it is writing, and
// c's reader delivers every frame to that end, then the reconnect takes
// the spare (run, dial). The reader keeps what the consumer has not taken
// (backlog: a consumer may be waiting in a Send for the spare); a relay
// gone silent is cut by read's silence bound.
func (m *HTTPMailbox) drain(c *clientCarrier) {
	select {
	case m.ssem <- struct{}{}:
	case <-c.dead: // a Send's write broke it and that Send, holding the lock, waits for the reopen, which waits for this takeover: nothing left to drain
		return
	}
	m.cmu.Lock()
	cur := m.cur == c
	if cur {
		m.cur = nil
	}
	m.cmu.Unlock()
	if !cur { // drained already, or ended
		m.unlockSend()
		return
	}
	c.wmu.Lock() // a ping may be writing
	err := WriteFrame(c.w, Frame{Kind: FrameNotice, Body: []byte{byte(NoticeDrain)}})
	if err == nil {
		err = c.w.Flush()
	}
	c.drained.Store(err == nil) // under wmu: no ping follows the DRAIN (its unread bytes would reset c, the relay's last frames lost)
	c.wmu.Unlock()
	m.unlockSend()
	if err != nil {
		c.kill()
		return
	}
	close(c.drainc)
}

// lockSend, unlockSend: the send lock (ssem).
func (m *HTTPMailbox) lockSend()   { m.ssem <- struct{}{} }
func (m *HTTPMailbox) unlockSend() { <-m.ssem }

// kill closes the carrier: a write that failed, a silent relay, Close.
// Its reader stops, even while it hands a frame over.
func (c *clientCarrier) kill() {
	c.once.Do(func() {
		close(c.dead)
		_ = c.rwc.Close()
		if c.stop != nil {
			c.stop()
		}
	})
}

// Heard is when the relay was last heard: the open's or claim's answer,
// its refusal of a carrier (a relay back without the share), and every
// read that got bytes on a carrier of the mailbox, whatever
// they carry (a frame of the other end's, the relay's ping, which comes
// at least every PingEvery on a carrier that carries nothing else). A
// caller whose own traffic with the other end stands still tells by it
// whether this end still reaches the relay.
func (m *HTTPMailbox) Heard() time.Time { return time.Unix(0, m.heard.Load()) }

// Reconnects is how many times a carrier broke and was reopened, and a
// channel closed at the next (Reconnecter).
func (m *HTTPMailbox) Reconnects() (uint64, <-chan struct{}) {
	m.gmu.Lock()
	defer m.gmu.Unlock()
	return m.gen, m.gch
}

func (m *HTTPMailbox) broke() {
	m.gmu.Lock()
	m.gen++
	close(m.gch)
	m.gch = make(chan struct{})
	m.gmu.Unlock()
}

// onQUIC marks the end moved to QUIC (QUIC, OneMigration): a carrier
// over QUIC came up; Select tells Moved why, once.
func (m *HTTPMailbox) onQUIC() {
	if m.moved.Swap(true) {
		return
	}
	close(m.quicc)
	if f, why := m.client().Moved, m.why.Load(); f != nil && m.sel && why != nil {
		f(*why)
	}
}

// set publishes the current carrier (nil: reconnecting) or, err set, the
// end.
func (m *HTTPMailbox) set(c *clientCarrier, err error) {
	m.cmu.Lock()
	m.cur = c
	if err != nil && m.ferr == nil {
		m.ferr = err
		close(m.ended)
	}
	close(m.upd)
	m.upd = make(chan struct{})
	m.cmu.Unlock()
}

// carrier waits for a carrier: the current one, or the end's error.
func (m *HTTPMailbox) carrier(ctx context.Context) (*clientCarrier, error) {
	m.once.Do(func() { m.wg.Add(1); go m.run() })
	for {
		m.cmu.Lock()
		c, err, upd := m.cur, m.ferr, m.upd
		m.cmu.Unlock()
		if err != nil {
			return nil, err
		}
		if c != nil {
			return c, nil
		}
		select {
		case <-upd:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// retry waits before reopening a carrier that broke at since (the n-th
// try); false once Abandon passed or the mailbox closed.
func (m *HTTPMailbox) retry(since time.Time, n int) bool {
	if !m.pause.waits(since) {
		return false
	}
	d := retryFirst
	if tn := m.client().tune; tn != nil && tn.retryFirst > 0 {
		d = tn.retryFirst
	}
	d <<= min(n, 8)
	if d > retryMax {
		d = retryMax
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-m.pause.over:
		return true // run ends
	case <-m.pause.woke:
		return true // the app is back: at once
	case <-m.sctx.Done():
		return false
	}
}

// run keeps the carrier: dial, read until it ends, reopen a broken one
// (counted, Reconnects, once the next one is up: the relay ended the old
// one before its 101, serveCarrier, so the Conn's resend covers every frame
// it took) until the relay's END, a refusal, Abandon without one, or Close.
func (m *HTTPMailbox) run() {
	defer m.wg.Done()
	defer close(m.frames)
	// the share ended while a carrier drained: what it read still reaches
	// the consumer (spec/CarrierDrain.tla Whole)
	defer m.deliverBacklog(nil)
	defer m.pause.stop()
	if n := m.client().Net; n != nil {
		n.Watch(m.sctx, m.netChanged)
	}
	var since time.Time
	tries, opened, lost := 0, false, false
	for {
		if m.pause.ran() {
			m.set(nil, ErrPauseOver)
			return
		}
		on := m.onNetwork()
		c, broke, err := m.dial()
		if c != nil {
			tlm("carrier quic=", c.quic, " resume=", c.resume, " sel=", m.sel, " chained=", m.home != nil)
		} else {
			tlm("carrier-fail broke=", broke, " err=", err)
		}
		if f := m.client().Dialed; f != nil {
			f(broke, err)
		}
		if err == nil {
			opened = true
			if c.quic {
				m.onQUIC()
			}
			if m.abandoned.Swap(false) {
				lost = true // a QUIC answer never read: counted as a break
			}
			if f := m.closeF.Load(); f != nil && lost { // a CLOSE the broken carrier may have lost
				if !c.resume && (WriteFrame(c.w, *f) != nil || c.w.Flush() != nil) {
					c.kill()
				} else {
					m.awaitEnd(c)
				}
			}
			if lost {
				lost = false
				if !c.resume && !m.resends.Load() && (m.recs.Load() || m.recSent.Load()) { // a raw consumer's data: nothing resends what the cut lost; loud, never a silent gap (a CLOSE still goes: written again)
					m.gapOnce.Do(func() { close(m.gap) })
				}
				if !c.resume { // a resumed carrier lost nothing (resume.go): the Conn must not rewind (its window again, kept as new frames each cut)
					m.broke()
				}
			}
			if c.resume { // FROM, then what the relay has not acked (the CLOSE too), while c is read: the relay resends too
				go m.resend(c)
			} else if m.parks && m.words.sent() > 0 { // published once the relay said which words it has (wordsAt)
				c.asks = true
			} else {
				m.set(c, nil)
			}
			m.pause.reads(c)
			if on.Err() != nil { // the network changed as c came up (netChanged)
				c.kill()
			}
			broke, err = m.read(c)
			if m.left.Load() { // the other end was detached PeerLeftAfter (peerGone)
				broke, err = false, ErrPeerLeft
			}
			if m.pause.ran() {
				broke, err = false, ErrPauseOver
			}
			m.peerReset() // what c was told of the other end goes with it (spec/ShareGone.tla OwnBreak)
			tlm("carrier-end quic=", c.quic, " broke=", broke, " err=", err)
			c.kill() // before cur goes: resend publishes no dead carrier
			m.set(nil, nil)
			if errors.Is(err, errDrainedEnd) {
				continue // nothing lost: the spare takes over at once
			}
		}
		if m.sctx.Err() != nil {
			m.set(nil, errMailboxClosed)
			return
		}
		if !broke {
			if c == nil {
				m.heard.Store(time.Now().UnixNano()) // the relay's refusal of the carrier
			}
			if opened && errors.Is(err, ErrUsedOrWrong) {
				err = relayGone{errGoneWhileAway} // the token died with the share
				if m.pause.outlasted() {          // this side was paused longer than the relay holds it
					err = ErrPauseOver
				}
			}
			m.set(nil, err)
			return
		}
		if c != nil { // a carrier that stood broke: the frames in it are lost
			lost = true
			since, tries = time.Now(), 0
		} else if since.IsZero() {
			since = time.Now()
		}
		if m.recut.Swap(false) { // rerace's own cut: the next carrier goes to the same relay at once, QUIC first (a chained one stays chained: no Switch)
			tries = 0
			continue
		}
		if m.toHome() { // a chained carrier broke: the next one goes to the code's relay itself, at once (spec/AnonChain Switch)
			tries = 0
			continue
		}
		if m.renet.Swap(false) { // what failed before failed on another network
			tries = 0
		}
		if !m.retry(since, tries) {
			m.set(nil, relayGone{fmt.Errorf("%w (%v)", errCarrierGone, err)})
			return
		}
		tries++
	}
}

// carrierRequest is the carrier's GET with Upgrade CarrierProto, on either
// carrier.
func carrierRequest(ctx context.Context, c *Client, kind Kind, tok string) (*http.Request, error) {
	op, claim := credential(tok)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url(kind, op), http.NoBody) // #nosec G704 -- the relay the caller chose (Client.Base)
	if err != nil {
		return nil, err
	}
	if claim != "" {
		req.Header.Set(ClaimHeader, claim)
	} else {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", CarrierProto)
	if n := raceNonce(ctx); n != "" {
		req.Header.Set(RaceHeader, n)
	}
	if resumeOn(ctx) {
		req.Header.Set(ResumeHeader, "1")
	}
	if h, ok := ctx.Value(tcpKey{}).(*tcpHold); ok && !h.raced { // Select: the relay may tell this side the path is bad
		req.Header.Set(SelectHeader, "1")
	}
	return req, nil
}

// start runs the mailbox on rwc, the carrier its claim came up on
// (claimOnce); up: an Upgrade carrier of the Client's own ladder, which
// Select watches (h: its connection). Another Client's stays on it until it
// breaks: the next one is raced. ask: it asked for the hop's resume.
func (m *HTTPMailbox) start(rwc io.ReadWriteCloser, up, ask bool, h *tcpHold) {
	c := m.newCarrier(rwc, false)
	c.resume = c.resume && ask
	if _, _, ok := m.client().quicAddr(m.quicPort); ok && up && m.sel {
		m.watchTCP(c, h)
	}
	m.claimed = c
	m.once.Do(func() { m.wg.Add(1); go m.run() })
}

// dial opens a carrier: broke, it did not open (a transport error, a
// proxy's answer), so it is tried again; else err is the relay's refusal.
// With the Client's Dial (or a test's dialDefault) it is that carrier;
// else the ladder: to an https relay QUIC raced against the HTTPS stream
// (quic.go), else the HTTPS stream; an answer on them without the switch
// (unswitched: a proxy that strips Upgrade) tries WebSocket last.
func (m *HTTPMailbox) dial() (c *clientCarrier, broke bool, err error) {
	if c, m.claimed = m.claimed, nil; c != nil {
		return c, false, nil
	}
	if d := m.client().Dial; d != nil || dialDefault != nil {
		if d == nil {
			d = dialDefault
		}
		return m.dialWith(d)
	}
	c, broke, err = m.dialUpgrade()
	if c != nil || !unswitched(err) {
		return c, broke, err
	}
	wc, wbroke, werr := m.dialWith(DialWebSocket)
	if errors.Is(werr, ErrUpdate) && !errors.Is(err, ErrUpdate) { // a relay without WebSocket: the proxy is the cause
		return nil, broke, err
	}
	return wc, wbroke, werr
}

// unswitched: a carrier answer without the switch that WebSocket may get
// past: no switch, a proxy's status, a switch to another protocol, or
// notice stripped or update (a proxy that strips the request's Upgrade;
// a real version refusal refuses WebSocket too).
func unswitched(err error) bool {
	return errors.As(err, new(errNotSwitched)) || errors.As(err, new(errRetry)) ||
		errors.Is(err, errUpgradeStripped) ||
		errors.Is(err, errNoUpgrade) || errors.Is(err, ErrUpdate)
}

// dialUpgrade opens the Upgrade carrier: QUIC raced against the HTTPS
// stream to an https relay, else the HTTPS stream.
func (m *HTTPMailbox) dialUpgrade() (c *clientCarrier, broke bool, err error) {
	if _, _, ok := m.client().quicAddr(m.quicPort); ok {
		if nc := m.waitTakeover(); nc != nil { // the takeover's carrier, its request answered
			return nc, false, nil
		}
		if qs := m.takeSpare(); qs != nil {
			c, broke, err := m.useQUIC(qs)
			if c != nil || !broke {
				return c, broke, err
			}
		}
		if m.sel && !m.moved.Load() {
			return m.dialSelect()
		}
		return m.raceCarrier()
	}
	return m.dialTCP(m.network())
}

// dialWith opens a carrier with d (a Client's Dial).
func (m *HTTPMailbox) dialWith(d func(context.Context, *Client, Kind, string) (io.ReadWriteCloser, bool, error)) (*clientCarrier, bool, error) {
	var ask atomic.Bool // a dialer that opens its carrier some other way never asks
	rwc, broke, err := d(context.WithValue(m.network(), askedKey{}, &ask), m.client(), m.kind, m.tok)
	if err != nil {
		return nil, broke, err
	}
	c := m.newCarrier(rwc, false)
	c.resume = c.resume && ask.Load()
	return c, false, nil
}

// dialDefault is a test's Dial for a Client that names none (the
// package's suite over DialWebSocket, ANONSHARE_CARRIER=ws); nil: dial's
// own carriers.
var dialDefault func(context.Context, *Client, Kind, string) (io.ReadWriteCloser, bool, error)

// dialTCP opens the carrier over the HTTPS stream (HTTP/1.1 Upgrade).
func (m *HTTPMailbox) dialTCP(ctx context.Context) (c *clientCarrier, broke bool, err error) {
	rwc, broke, err := DialUpgrade(ctx, m.client(), m.kind, m.tok)
	if err != nil {
		return nil, broke, err
	}
	return m.newCarrier(rwc, false), false, nil
}

// deliverBacklog hands the consumer what a drained carrier read that it
// has not taken (run's goroutine only); false: the mailbox closed first,
// or c (nil: none) died meanwhile, the rest kept for the next carrier;
// true with the rest kept: c was drained meanwhile, and its reader then
// reads it to its end into the backlog (mutant backlog-blocks); a
// Send that broke c waits for the reopen and may hold the consumer (a
// Conn reads in the goroutine that sends; spec/CarrierDrain.tla Reopen,
// mutant backlog-first).
func (m *HTTPMailbox) deliverBacklog(c *clientCarrier) bool {
	var dead, drained chan struct{}
	if c != nil {
		dead, drained = c.dead, c.drainc
	}
	for len(m.backlog) > 0 {
		select {
		case m.frames <- m.backlog[0]:
			m.backlog = m.backlog[1:]
		case <-drained: // c drained in turn: read it to its end behind the rest (spec/CarrierDrain.tla Redrain)
			return true
		case <-dead:
			return false
		case <-m.sctx.Done():
			return false
		}
	}
	m.backlog = nil
	return true
}

// PeerLeftAfter is how long the other end stays detached at the relay
// (no carrier attached: its process killed, its network gone) before
// this side ends with ErrPeerLeft (spec/ShareGone.tla N); a re-attach
// cancels it. AckWait and the relay's Abandon stay the backstops.
const PeerLeftAfter = 20 * time.Second

// ErrPeerLeft: the relay told this side the other end had no carrier for
// PeerLeftAfter (spec/ShareGone.tla PeerLeft).
var ErrPeerLeft = errors.New("the other side left (gone from the relay for 20 s), so the share stopped; ask them to share again")

// peerNotice takes the relay's notice of the other end's carriers on c
// (spec/ShareGone.tla Deliver): detached starts the timer (a running one
// goes on), attached cancels it.
func (m *HTTPMailbox) peerNotice(c *clientCarrier, det bool) {
	m.pmu.Lock()
	defer m.pmu.Unlock()
	m.peerSaid(c, det)
}

// peerSaid is peerNotice; pmu held.
func (m *HTTPMailbox) peerSaid(c *clientCarrier, det bool) {
	m.pc, m.pdet = c, det
	if !det || m.pause.any() { // a pause has its own bound (spec/SharePark.tla Notice)
		m.peerStop()
		return
	}
	if m.pt == nil {
		g := m.pgen
		m.pt = time.AfterFunc(PeerLeftAfter, func() { m.peerGone(g) })
	}
}

// peerReset forgets what the carrier read was told (spec/ShareGone.tla
// OwnBreak): the relay tells the state again on the next.
func (m *HTTPMailbox) peerReset() {
	m.pmu.Lock()
	defer m.pmu.Unlock()
	m.peerStop()
	m.pc, m.pdet = nil, false
}

// peerStop stops the timer; one already firing finds pgen moved. pmu held.
func (m *HTTPMailbox) peerStop() {
	if m.pt != nil {
		m.pt.Stop()
		m.pt = nil
	}
	m.pgen++
}

// peerGone is the timer g firing (spec/ShareGone.tla PeerLeft): unless
// stopped since, the carrier read is cut and run ends with ErrPeerLeft.
func (m *HTTPMailbox) peerGone(g uint64) {
	m.pmu.Lock()
	if g != m.pgen || m.pc == nil {
		m.pmu.Unlock()
		return
	}
	m.left.Store(true)
	c := m.pc
	m.pmu.Unlock()
	c.kill()
}

// frameHeader is a frame's kind and length.
const frameHeader = 4

// sendFrame is a carrier's write buffer: the largest frame in one write.
const sendFrame = frameHeader + MaxFrame

// read delivers c's frames until it ends: broke, it broke or fell silent
// (no frame, not even a ping, for carrierSilence); else err is the
// relay's END.
func (m *HTTPMailbox) read(c *clientCarrier) (broke bool, err error) {
	if !m.deliverBacklog(c) { // a drained carrier's frames come first
		if m.sctx.Err() != nil {
			return false, m.sctx.Err()
		}
		return true, errors.New("the connection to the relay broke")
	}
	silence := m.client().tune.carrierSilence()
	silent := time.AfterFunc(silence, c.kill)
	defer silent.Stop()
	go c.ping(m)
	// bytes are progress: a frame arriving slower than the bound (a
	// starved relay or party) is not silence
	rd := bufio.NewReaderSize(progress{c.rwc, silent, silence, &m.heard}, 64<<10)
	for {
		f, err := ReadFrame(rd)
		if errors.Is(err, ErrFrame) {
			return false, err
		}
		if err == io.EOF && c.drained.Load() {
			return true, errDrainedEnd // every frame the relay wrote on c arrived
		}
		if err != nil {
			return true, fmt.Errorf("the connection to the relay broke (%w)", err)
		}
		switch f.Kind {
		case FrameEnd:
			return false, endOf(f.Body)
		case FrameNotice: // advisory: nothing to do (a ping), the relay's MIGRATE, the other end's carriers, or the hop's ACK or FROM
			if c.sel != nil && len(f.Body) == 1 && Notice(f.Body[0]) == NoticeMigrate {
				select {
				case c.sel <- struct{}{}:
				default:
				}
			}
			if len(f.Body) == 1 && Notice(f.Body[0]) == NoticeBound {
				m.boundOnce.Do(func() { close(m.boundc) })
			}
			if len(f.Body) == 1 && (Notice(f.Body[0]) == NoticePeerDetached || Notice(f.Body[0]) == NoticePeerAttached) {
				m.peerNotice(c, Notice(f.Body[0]) == NoticePeerDetached)
			}
			m.parkNotice(c, f)
			if c.resume {
				if err := m.hopRead(c, f); err != nil {
					return false, err
				}
			}
			silent.Reset(silence)
			continue
		}
		if c.resume {
			if !c.from {
				return false, fmt.Errorf("%w: a frame before the relay's FROM", ErrFrame)
			}
			if c.skip > 0 { // resent: this side has it
				c.skip--
				silent.Reset(silence)
				continue
			}
		}
		if m.closing.Load() { // this side closed: nobody reads
			m.took(c, len(f.Body))
			silent.Reset(silence)
			continue
		}
		silent.Stop()         // a slow reader is not a silent relay
		if c.drained.Load() { // the consumer may wait on a Send for the spare: keep reading to c's end
			m.took(c, len(f.Body))
			if len(m.backlog) == 0 {
				select {
				case m.frames <- f:
					silent.Reset(silence)
					continue
				default:
				}
			}
			m.backlog = append(m.backlog, f)
			silent.Reset(silence)
			continue
		}
		select {
		case m.frames <- f:
			m.took(c, len(f.Body))
		case <-c.drainc: // drained while the consumer did not read: f leads the backlog
			m.took(c, len(f.Body))
			m.backlog = append(m.backlog, f)
		case <-c.dead: // a write found it broken: f is lost with it (resumed: uncounted, the relay resends it)
			return true, errors.New("the connection to the relay broke")
		case <-m.sctx.Done():
			return false, m.sctx.Err()
		}
		silent.Reset(silence)
	}
}

// ping writes a NOTICE ping up every PingEvery until c dies: the relay
// takes a carrier silent for 3 pings as gone (serveUp), also while this
// side has nothing to send or reads nothing. A ping is skipped while a
// write holds the carrier (its bytes go up, or the relay is not reading).
func (c *clientCarrier) ping(m *HTTPMailbox) {
	t := time.NewTicker(m.client().tune.pingInterval())
	defer t.Stop()
	for {
		ack := false
		select {
		case <-c.dead:
			return
		case <-m.sctx.Done(): // Close: c too, current or not yet (a resumed carrier's resend)
			c.kill()
			return
		case <-t.C:
		case <-m.ackc: // the reader's: hopAckEvery frames or hopAckBytes read since the last ACK
			ack = true
		}
		if ack {
			c.wmu.Lock() // an ACK waits for a write: it frees the relay's kept frames
		} else if !c.wmu.TryLock() {
			continue
		}
		if c.drained.Load() { // DRAIN was c's last frame up
			c.wmu.Unlock()
			return
		}
		f := Frame{Kind: FrameNotice, Body: []byte{byte(NoticePing)}}
		if v := m.hin.Load(); c.resume && v != m.hsent.Load() { // the ACK is a ping too
			f = hopNotice(NoticeAck, v)
			m.hsent.Store(v)
		}
		err := WriteFrame(c.w, f)
		if err == nil {
			err = c.w.Flush()
		}
		c.wmu.Unlock()
		if err != nil {
			c.kill()
			return
		}
	}
}

// progress is a carrier's reader that resets its silence timer at every
// read that got bytes, and notes when (heard).
type progress struct {
	io.Reader
	silent *time.Timer
	d      time.Duration // the silence bound
	heard  *atomic.Int64 // the mailbox's (Heard)
}

func (p progress) Read(b []byte) (int, error) {
	n, err := p.Reader.Read(b)
	if n > 0 {
		p.heard.Store(time.Now().UnixNano())
		p.silent.Reset(p.d)
	}
	return n, err
}

// Send writes f into the carrier (returning once it is written, blocking
// while TCP's window is shut); after CLOSE, Send returns closed. A frame
// written into a carrier that broke is lost (nil: the Conn resends on
// Reconnects); the relay's refusal comes back as the end's error.
func (m *HTTPMailbox) Send(ctx context.Context, f Frame) error {
	m.lockSend()
	defer m.unlockSend()
	if m.serr != nil {
		return m.serr
	}
	if kindByte[f.Kind] == 0 || len(f.Body) > MaxFrame {
		return fmt.Errorf("%w: %q, %d bytes", ErrFrame, f.Kind, len(f.Body))
	}
	select {
	case <-m.gap:
		if f.Kind != FrameClose {
			return errHopGap
		}
	default:
	}
	_, reopened := m.Reconnects()
	var c *clientCarrier
	var err error
	for {
		if c, err = m.carrier(ctx); err != nil {
			if ctx.Err() == nil { // the end's error; this Send's own ctx is not sticky
				m.serr = err
				return err
			}
			return notTaken{err}
		}
		if !c.resume || m.keep(c, f) {
			break
		}
	}
	if m.parks {
		m.words.add(f, !c.resume)
	}
	if f.Kind == FrameBind {
		m.bindKept.Store(c.resume)
	}
	if f.Kind == FrameClose {
		m.closing.Store(true)
		m.closeF.Store(&f)
	}
	killed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { c.kill(); close(killed) })
	c.wmu.Lock()
	err = WriteFrame(c.w, f)
	if err == nil {
		err = c.w.Flush()
	}
	c.wmu.Unlock()
	stopped := stop()
	if !stopped { // the kill started: it ends c before this Send returns, never the next Send's write
		<-killed
	}
	switch {
	case err != nil && !stopped:
		return ctx.Err() // the carrier was killed and reopens: not sticky, a CLOSE after it still goes
	case err != nil && c.resume: // kept: the next carrier writes it again (run's resend)
		c.kill()
		if f.Kind == FrameClose {
			m.serr = errClosed
		}
		return nil
	case err != nil:
		// the carrier broke under the write: reopened, the frame is lost
		// (the Conn resends); else the end's error
		c.kill() // its reader stops too, so the reopen starts
		select {
		case <-reopened:
			if f.Kind == FrameClose { // run wrote it again into the new carrier
				m.serr = errClosed
			}
			return nil
		case <-ctx.Done(): // this Send holds the send lock: a Close behind it must not wait for Abandon
			return ctx.Err()
		case <-m.ended:
		}
		m.serr = m.endErr()
		return m.serr
	case f.Kind == FrameClose:
		m.serr = errClosed
		m.awaitEnd(c)
	}
	return nil
}

// Bind is the sender's BIND of its nf1 address to the share's box:
// rid and its registration proof
// for this relay (capaddr.RegistrationProof). It returns once the relay
// answers NoticeBound, or with the error the box ended with when the bind
// did not hold (the relay ends the box: reason "bind"). Only the sender,
// once the box is claimed, and once.
func (m *HTTPMailbox) Bind(ctx context.Context, rid [agentservices.RIDSize]byte, proof []byte) error {
	if err := m.sendBind(ctx, rid, proof); err != nil {
		return err
	}
	return m.bound(ctx)
}

// BindAhead is Bind for a sender that sends its address next: it returns
// once no frame sent after it can reach the receiver without the bind. The
// relay takes a carrier's frames in order and ends the box at a bind that
// does not hold, so nothing sent behind one is forwarded then; the
// receiver's and this side's next read say why. On a carrier that resumes,
// that is at once: a cut writes both again, in order. On another, which may
// lose the BIND alone, at NoticeBound, as Bind (spec/ShareAddr.tla Bind,
// SendCap; TestAddressNeverAheadOfItsBind).
func (m *HTTPMailbox) BindAhead(ctx context.Context, rid [agentservices.RIDSize]byte, proof []byte) error {
	if err := m.sendBind(ctx, rid, proof); err != nil || m.bindKept.Load() {
		return err
	}
	return m.bound(ctx)
}

func (m *HTTPMailbox) sendBind(ctx context.Context, rid [agentservices.RIDSize]byte, proof []byte) error {
	set, err := carriage.Encode([]carriage.Token{{Type: carriage.NF1Bind, Bytes: append(rid[:], proof...)}})
	if err != nil {
		return err
	}
	return m.Send(ctx, Frame{Kind: FrameBind, Body: set})
}

// bound waits for the relay's answer to the BIND.
func (m *HTTPMailbox) bound(ctx context.Context) error {
	select {
	case <-m.boundc:
		return nil
	case <-m.ended:
		return fmt.Errorf("the relay ended the share at its bind: %w", m.endErr())
	case <-ctx.Done():
		return ctx.Err()
	}
}

// closeTries: a CLOSE is written into at most this many carriers.
const closeTries = 3

// awaitEnd: c carries this side's CLOSE; without the relay's END (its
// answer) within a ping, c is dropped and the CLOSE written again into
// the next carrier (run), closeTries carriers at most. It helps once a
// path that lost the CLOSE heals; the relay's carrier read deadline and
// Abandon bound the rest (TestCloseResentUntilEnded).
func (m *HTTPMailbox) awaitEnd(c *clientCarrier) {
	if m.closeN.Add(1) >= closeTries {
		return
	}
	time.AfterFunc(m.client().tune.pingInterval(), func() {
		select {
		case <-m.ended:
		default:
			c.kill()
		}
	})
}

// endErr is the end's error once ended is closed.
func (m *HTTPMailbox) endErr() error {
	m.cmu.Lock()
	defer m.cmu.Unlock()
	return m.ferr
}

// CloseSend ends this side's sending and waits for the relay's END (the
// session ended: after this side's CLOSE, or the peer's): frames that
// arrive meanwhile are dropped. nil at the END of a closed session.
func (m *HTTPMailbox) CloseSend() error {
	m.lockSend()
	if m.serr == nil {
		m.serr = errClosed
	}
	m.unlockSend()
	m.closing.Store(true)
	m.once.Do(func() { m.wg.Add(1); go m.run() })
	go func() { // what the reader holds back
		for range m.frames {
		}
	}()
	select {
	case <-m.ended:
	case <-m.sctx.Done():
		return errMailboxClosed
	}
	if err := m.endErr(); !errors.Is(err, errClosed) {
		return err
	}
	return nil
}

// Recv returns the next frame off the carrier; the relay's END is the
// session's end error (ErrExpired, ErrBudget, ErrPeerGone, closed).
func (m *HTTPMailbox) Recv(ctx context.Context) (Frame, error) {
	m.once.Do(func() { m.wg.Add(1); go m.run() })
	select {
	case <-m.gap:
		return Frame{}, errHopGap
	default:
	}
	select {
	case <-m.gap:
		return Frame{}, errHopGap
	case f, ok := <-m.frames:
		if !ok {
			return Frame{}, m.endErr()
		}
		return f, nil
	case <-ctx.Done():
		return Frame{}, ctx.Err()
	}
}

// Close ends the carrier and waits for it.
func (m *HTTPMailbox) Close() error {
	m.cancel()
	if qs := m.takeSpare(); qs != nil {
		_ = qs.Close()
	}
	if nc := m.takeNext(); nc != nil {
		nc.kill()
	}
	m.cmu.Lock()
	c := m.cur
	m.cmu.Unlock()
	if c != nil {
		c.kill()
	}
	m.wg.Wait()
	return nil
}
