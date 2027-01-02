// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package relaychain carries an anonymous share between relays
// (spec/AnonChain): a party claims a code at its own relay (the entry,
// nearest or least loaded), which carries the claim and the party's
// carrier to the code's relay (home), where the share is paired and
// counted, once. The relay-to-relay legs are link's chaining
// (peerlink.Forward, link.ForwardConfig.MaxHops 2) over quiclink: a pool
// of Config.Conns QUIC connections per relay pair, shared by every share,
// each carrier a stream of its own on the least loaded one. The relays
// copy the parties' sealed frames as they are: they see ciphertext only.
// Relays prove themselves to each other with the Ed25519 identity key the
// signed relay list pins (relaylist.Relay.Pin, relaylist.LoadIdentity) and
// take legs only from, and make them only to, listed relays.
package relaychain

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/quic-go"
	"golang.org/x/time/rate"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
)

// MaxHops is the relay-to-relay legs a claim may cross (AnonChain.tla
// HopsBounded): entry, at most one relay between, home.
const MaxHops = 2

// DefaultConns is the pool's connections per relay pair: between two
// regions with BBR one connection carried 80-96 MB/s, four 140-165.
const DefaultConns = 4

// DefaultHolderPerHour is how many claims an hour home takes from one
// forwarding relay (AnonChain.tla ForwardLimited's HolderCap): every
// source behind that relay shares it, so it sits well above a source's
// anonshare.Limits.PerHour.
const DefaultHolderPerHour = 3000

// openTimeout bounds a leg's open and its answer.
const openTimeout = 15 * time.Second

// Config is a relay's chaining.
type Config struct {
	Self int                // this relay's id in the list
	Key  ed25519.PrivateKey // this relay's identity key, pinned as Self's Pin
	// List is the signed relay list as the relay verified it last.
	List func() relaylist.List
	RV   *anonshare.Rendezvous
	// PacketConn is the UDP socket other relays' legs arrive on.
	PacketConn net.PacketConn
	// Addr is the UDP address of a relay's chaining socket
	// (relaylist.Relay.ChainAddr; tests: their sockets'); "": the relay
	// takes no part in chaining.
	Addr func(r relaylist.Relay) string
	// DialQUIC, when set, dials a relay's chaining address (Addr's)
	// in place of quic.DialAddr and its own UDP socket: a test's
	// in-memory network (anonrelaytest.NewSim).
	DialQUIC func(ctx context.Context, addr string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error)
	// Conns is the pool's connections per relay pair (0: DefaultConns);
	// HolderPerHour the claims an hour taken from one forwarding relay
	// (0: DefaultHolderPerHour).
	Conns         int
	HolderPerHour int
	// Claimed and Carried, both optional, are the code's relay's metrics:
	// only home sees a chained claim pair and its carrier leg (the entry
	// counts its own route). Claimed is told of each claim home pairs for
	// another relay; Carried of the bytes each read and write of a
	// carrier leg home serves moved.
	Claimed func()
	Carried func(read, written int)
}

// Chain is a relay's side of chaining: Serve takes other relays' legs,
// ServeClaim and ServeCarrier are the parties' HTTP routes.
type Chain struct {
	cfg  Config
	node *quiclink.Node

	// draining ends the waits for a claim's outcome once Drain starts: they
	// hold a leg up to a whole handshake.
	draining context.Context
	drain    context.CancelFunc

	mu      sync.Mutex
	holders map[string]*rate.Limiter // by forwarding relay

	dials atomic.Int64 // pool connections dialled (tests)
	legs  atomic.Int64 // carrier legs home serves now (tests)
}

// New makes a relay's Chain; Serve runs it.
func New(cfg Config) (*Chain, error) {
	if cfg.Self < 1 || len(cfg.Key) != ed25519.PrivateKeySize || cfg.List == nil || cfg.RV == nil || cfg.PacketConn == nil || cfg.Addr == nil {
		return nil, errors.New("relaychain: Config needs Self, Key, List, RV, PacketConn and Addr")
	}
	cfg.Conns = cmp(cfg.Conns, DefaultConns)
	cfg.HolderPerHour = cmp(cfg.HolderPerHour, DefaultHolderPerHour)
	c := &Chain{cfg: cfg, holders: map[string]*rate.Limiter{}}
	c.draining, c.drain = context.WithCancel(context.Background())
	srv, err := c.serverTLS()
	if err != nil {
		return nil, err
	}
	c.node, err = quiclink.New(quiclink.Config{
		PacketConn: cfg.PacketConn, TLS: srv, ServedPeer: c.servedPeer, Dial: c.dial,
		Conns: cfg.Conns, Window: 1 << 20, MaxWindow: 16 << 20,
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

func cmp(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

// Serve takes other relays' legs until Drain.
func (c *Chain) Serve() error { return c.node.Serve(c.accept) }

// Drain stops taking and making legs; at ctx's end it cuts those left.
func (c *Chain) Drain(ctx context.Context) error {
	c.drain()
	return c.node.Drain(ctx)
}

// header is a leg's open: a claim of home's channel, or the carrier of
// home's end token.
type header struct {
	Op      string         `json:"op"` // "claim" or "carrier"
	Home    int            `json:"home"`
	Channel int            `json:"channel,omitempty"`
	At      anonshare.At   `json:"at,omitzero"`
	W       anonshare.Wire `json:"w,omitzero"`
	ID      []byte         `json:"id,omitempty"` // the claim's; a relay from before ids sends and reads none, and takes the claim all the same
	Token   string         `json:"token,omitempty"`
	Resume  bool           `json:"resume,omitempty"` // the party asks for the hop's resume (anonshare.Claim.Resume); a relay from before it passes none on, or reads none
}

// claim is the claim h brings; nil: not one.
func (h *header) claim() *anonshare.Claim {
	if c := (&anonshare.Claim{V: anonshare.RecordVersion, W: &h.W, ID: h.ID, Channel: h.Channel, At: h.At}); c.Whole() {
		c.Resume = h.Resume
		return c
	}
	return nil
}

// codeUsed refuses a carrier leg whose token names no end at home
// (anonshare.ErrUsedOrWrong).
const codeUsed = 9

// accept is a leg another relay opened: home's own, or forwarded on toward
// home (peerlink.Forward: the hop count, the onward answer, the join).
func (c *Chain) accept(peer string, raw []byte, s peerlink.Session) {
	var h header
	cs, _ := s.(peerlink.ChainSession)
	if json.Unmarshal(raw, &h) != nil || cs == nil {
		_ = s.Reset()
		return
	}
	if h.Home != c.cfg.Self {
		peerlink.Forward(c.route, link.ForwardConfig{MaxHops: MaxHops, AnswerTimeout: openTimeout})(peer, raw, s)
		return
	}
	if cs.Chain().Hops >= MaxHops { // the last leg of a longer path (Forward counts the ones before)
		_ = cs.Refuse(link.CodeHopLimit, fmt.Sprintf("the path crossed %d hops (MaxHops %d)", cs.Chain().Hops, MaxHops))
		return
	}
	switch h.Op {
	case "claim":
		in := h.claim()
		if in == nil {
			_ = s.Reset()
			return
		}
		c.homeClaim(peer, in, cs)
	case "carrier":
		e := c.cfg.RV.End(h.Token)
		if e == nil {
			_ = cs.Refuse(codeUsed, anonshare.ErrUsedOrWrong.Error())
			return
		}
		_ = cs.Accept()
		c.legs.Add(1)
		defer c.legs.Add(-1)
		var conn net.Conn = cs
		if c.cfg.Carried != nil {
			conn = carried{cs, c.cfg.Carried}
		}
		anonshare.ServeStream(conn, e, h.Resume)
	default:
		_ = cs.Refuse(link.CodeNoRoute, "relaychain: unknown leg "+strconv.Quote(h.Op))
	}
}

// carried is a carrier leg whose reads and writes Config.Carried counts;
// the leg's CloseWrite stays (ServeStream ends its writes with it).
type carried struct {
	peerlink.ChainSession
	count func(read, written int)
}

func (c carried) Read(p []byte) (int, error) {
	n, err := c.ChainSession.Read(p)
	c.count(n, 0)
	return n, err
}

func (c carried) Write(p []byte) (int, error) {
	n, err := c.ChainSession.Write(p)
	c.count(0, n)
	return n, err
}

// route is a forwarded leg's next relay: home, when listed.
func (c *Chain) route(ctx context.Context, _ string, raw []byte, _ peerlink.Session) (peerlink.Session, error) {
	var h header
	_ = json.Unmarshal(raw, &h) // accept parsed it
	return c.node.Open(ctx, strconv.Itoa(h.Home), raw)
}

// reply is home's answer to a claim leg: the HTTP answer the entry gives
// the party. Unread: home refused the claim before it looked the code up,
// so the entry charges nobody for it.
type reply struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body"`
	Unread bool            `json:"unread,omitempty"`
	Again  bool            `json:"again,omitempty"` // the claim had claimed it already (anonshare.Rendezvous.ClaimEnd)
}

// outcome follows a reply that paired a claim, once home knows: whether the
// sender confirmed the receiver's words (anonshare.RelayEnd.Paired). An
// entry that reads none counts the claim as failed.
type outcome struct {
	Paired bool `json:"paired"`
}

// outcomeWait is how long the entry waits for an outcome: a pause of the
// sender, and the pairing after it. A claim that takes longer (more pauses)
// counts as failed.
const outcomeWait = anonshare.ParkFor + 2*anonshare.Handshake + openTimeout

// homeClaim claims in for the forwarding relay peer, within
// that relay's budget, and answers the entry's HTTP answer; the token
// names home ("<home>.<token>") so the party's carrier at the entry
// comes here. The claim's outcome follows on the same leg.
func (c *Chain) homeClaim(peer string, in *anonshare.Claim, s peerlink.ChainSession) {
	defer s.Close()
	_ = s.Accept()
	var out any
	status := http.StatusOK
	err := fmt.Errorf("%w: this relay takes no more claims from the relay you are on this hour; claim at the code's relay", anonshare.ErrBudget)
	var end *anonshare.RelayEnd
	unread, again := true, false
	if c.holder(peer).Allow() {
		unread = false
		if end, again, err = c.cfg.RV.ClaimForwarded(in); err == nil {
			sid := end.SID()
			out = map[string]any{"sid": sid[:], "token": strconv.Itoa(c.cfg.Self) + "." + end.Token(), "w": end.OpenerWire(), "alt": c.homeAlt(), "park": end.Parks()}
			if in.Resume && c.cfg.RV.Drain { // and so does the carrier's leg (ServeStream)
				out.(map[string]any)["resume"] = true
			}
			if c.cfg.Claimed != nil && !again {
				c.cfg.Claimed()
			}
		}
	}
	if err != nil {
		rec := &recorder{h: http.Header{}}
		anonshare.WriteError(rec, err)
		status, out = rec.status, json.RawMessage(rec.body)
	}
	b, _ := json.Marshal(out)
	enc := json.NewEncoder(s)
	if enc.Encode(reply{Status: status, Body: b, Unread: unread, Again: again}) != nil || end == nil {
		return
	}
	ctx, cancel := context.WithCancel(c.draining) // the share's own bounds end the wait: a paused sender's claim waits for it
	defer cancel()
	go func() { // the entry says nothing more: a read ends with the leg
		_, _ = s.Read(make([]byte, 1))
		cancel()
	}()
	_ = enc.Encode(outcome{Paired: end.Paired(ctx)})
}

// homeAlt is home's offer of itself (anonshare.AltRelay, its listed
// URL): the receiver's carrier goes there directly when the chained one
// breaks (spec/AnonChain Switch).
func (c *Chain) homeAlt() []anonshare.AltPath {
	if r, ok := c.cfg.List().Lookup(c.cfg.Self); ok {
		return []anonshare.AltPath{{Kind: anonshare.AltRelay, URL: r.URL}}
	}
	return nil
}

// holder is the forwarding relay peer's claim budget at home.
func (c *Chain) holder(peer string) *rate.Limiter {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.holders[peer]
	if l == nil {
		l = rate.NewLimiter(rate.Every(time.Hour/time.Duration(c.cfg.HolderPerHour)), c.cfg.HolderPerHour)
		c.holders[peer] = l
	}
	return l
}

// recorder keeps the answer anonshare.WriteError writes.
type recorder struct {
	h      http.Header
	status int
	body   []byte
}

func (r *recorder) Header() http.Header         { return r.h }
func (r *recorder) WriteHeader(s int)           { r.status = s }
func (r *recorder) Write(b []byte) (int, error) { r.body = append(r.body, b...); return len(b), nil }

// errUnreachable answers a party whose code's relay this relay cannot
// carry it to; no notice, so the client claims at that relay itself
// (anonshare.ErrNoChain).
const errUnreachable = "this relay cannot reach the share code's relay right now; claim at that relay"

func writeNoChain(w http.ResponseWriter, why string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusBadGateway)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{errUnreachable + " (" + why + ")"})
}

// open opens a leg to home and waits for its answer.
func (c *Chain) open(ctx context.Context, h header) (peerlink.ChainSession, error) {
	if h.Home == c.cfg.Self {
		return nil, errors.New("relaychain: a leg to this relay itself")
	}
	r, ok := c.cfg.List().Lookup(h.Home)
	if !ok {
		return nil, fmt.Errorf("relay %d is not in the relay list", h.Home)
	}
	if c.cfg.Addr(r) == "" {
		return nil, fmt.Errorf("relay %d takes no part in chaining (the relay list gives it no chain port)", h.Home)
	}
	raw, _ := json.Marshal(h)
	s, err := c.node.Open(ctx, strconv.Itoa(h.Home), raw)
	if err != nil {
		return nil, err
	}
	cs := s.(peerlink.ChainSession)
	if err := cs.Answered(ctx); err != nil {
		_ = s.Reset()
		return nil, err
	}
	return cs, nil
}

// ServeClaim is GET chain, a carrier request with a share's claim
// (anonshare.Client.ClaimVia, anonshare.ClaimHeader) whose split
// (anonshare.At) names the code's relay, claimed through this one. This
// relay charges the claim to ip's budget of failed claims, unless it pairs
// or no relay looked its code up, and carries it to that relay, which pairs
// it (once, whatever relay a claim comes through) for the claim's id; then
// it opens the carrier's leg there and answers the party on its connection,
// which is that carrier from then on. A leg lost on the way leaves the
// claim to be asked again, here or at the code's relay, with the same id. A
// code of this relay is claimed here, as anonshare.ServeClaim does.
// claimed (nil: none) is told of each session claimed.
func (c *Chain) ServeClaim(w http.ResponseWriter, r *http.Request, ip netip.Addr, claimed func()) {
	if in, old := anonshare.OldClaim(w, r, anonshare.KindShare); old {
		c.oldClaim(w, r, in, ip, claimed)
		return
	}
	if in, err := anonshare.ReadClaim(r, anonshare.KindShare); err == nil && in.Relay == c.cfg.Self {
		anonshare.ServeClaim(w, r, c.cfg.RV, anonshare.KindShare, ip, claimed)
		return
	}
	conn, rd, s := anonshare.ForwardClaim(w, r, func(in *anonshare.Claim) (io.Closer, anonshare.Frame) {
		return c.forward(w, r, in, ip, claimed)
	})
	if s != nil {
		c.splice(conn, rd, s.(peerlink.ChainSession))
	}
}

// oldClaim is ServeClaim for an anonshare.OldClaim (nil: answered already):
// the answer alone; the token in it brings the carrier (ServeCarrier).
func (c *Chain) oldClaim(w http.ResponseWriter, r *http.Request, in *anonshare.Claim, ip netip.Addr, claimed func()) {
	if in == nil {
		return
	}
	if in.Relay == c.cfg.Self {
		anonshare.AnswerOldClaim(w, c.cfg.RV, anonshare.KindShare, in, ip, claimed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), openTimeout)
	defer cancel()
	if rep := c.claimHome(ctx, w, r, in, ip); rep != nil {
		if claimed != nil {
			claimed()
		}
		writeJSON(w, rep.Status, rep.Body)
	}
}

// claimHome claims in at the code's relay, charged to ip here; nil: it
// answered the party itself.
func (c *Chain) claimHome(ctx context.Context, w http.ResponseWriter, r *http.Request, in *anonshare.Claim, ip netip.Addr) *reply {
	if in.Relay <= 0 {
		anonshare.WriteError(w, anonshare.ErrUpdate)
		return nil
	}
	if err := c.cfg.RV.ChainAdmit(); err != nil { // this hop's month budget: the code's relay may still have room
		writeNoChain(w, err.Error())
		return nil
	}
	done, err := c.cfg.RV.AllowClaim(ip)
	if err != nil {
		anonshare.WriteError(w, err)
		return nil
	}
	s, err := c.open(ctx, header{Op: "claim", Home: in.Relay, Channel: in.Channel, At: in.At, W: *in.W, ID: in.ID, Resume: in.Resume})
	if err != nil {
		done(r.Context().Err() != nil) // a party that hung up may have burned the code: home claims once the leg is up
		writeNoChain(w, err.Error())
		return nil
	}
	var rep reply
	dec := json.NewDecoder(io.LimitReader(s, 8<<10))
	if dec.Decode(&rep) != nil || rep.Status == 0 {
		_ = s.Close()
		done(true)
		writeNoChain(w, "the code's relay gave no answer")
		return nil
	}
	if rep.Status != http.StatusOK {
		_ = s.Close()
		done(!rep.Unread)
		writeJSON(w, rep.Status, rep.Body)
		return nil
	}
	go func() { // the outcome is the parties' own handshake's
		defer s.Close()
		_ = s.SetReadDeadline(time.Now().Add(outcomeWait))
		defer context.AfterFunc(c.draining, func() { _ = s.Reset() })()
		var o outcome
		done(dec.Decode(&o) != nil || !o.Paired)
	}()
	return &rep
}

// forward claims in at the code's relay and opens the carrier's leg there;
// nil: it answered the party itself.
func (c *Chain) forward(w http.ResponseWriter, r *http.Request, in *anonshare.Claim, ip netip.Addr, claimed func()) (io.Closer, anonshare.Frame) {
	none := anonshare.Frame{}
	ctx, cancel := context.WithTimeout(r.Context(), openTimeout)
	defer cancel()
	rep := c.claimHome(ctx, w, r, in, ip)
	if rep == nil {
		return nil, none
	}
	var end struct {
		Token  string `json:"token"`
		Resume bool   `json:"resume"`
	}
	_ = json.Unmarshal(rep.Body, &end)
	_, tok, _ := strings.Cut(end.Token, ".")
	leg, err := c.open(ctx, header{Op: "carrier", Home: in.Relay, Token: tok, Resume: end.Resume})
	if err != nil {
		writeNoChain(w, err.Error())
		return nil, none
	}
	_ = leg.SetReadDeadline(time.Now().Add(openTimeout))
	if err := anonshare.TakeSwitch(leg); err != nil { // the party gets this relay's own, the answer behind it
		_ = leg.Reset()
		writeNoChain(w, err.Error())
		return nil, none
	}
	_ = leg.SetReadDeadline(time.Time{})
	if claimed != nil && !rep.Again {
		claimed()
	}
	first, err := anonshare.ClaimedFrame(rep.Body)
	if err != nil {
		_ = leg.Reset()
		writeNoChain(w, err.Error())
		return nil, none
	}
	return leg, first
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ServeCarrier is GET carrier with Upgrade anonshare.CarrierProto for any
// end token: this relay's own (anonshare.ServeCarrier), or one ServeClaim
// got from another relay ("<home>.<token>"), whose carrier this relay
// splices to a stream to home, byte for byte: either side's end ends the
// other.
func (c *Chain) ServeCarrier(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	hs, t, chained := strings.Cut(tok, ".")
	home, err := strconv.Atoi(hs)
	if !chained || err != nil || home == c.cfg.Self {
		if chained && err == nil {
			tok = t
		}
		anonshare.ServeCarrier(w, r, c.cfg.RV.End(tok))
		return
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), anonshare.CarrierProto) {
		anonshare.WriteError(w, anonshare.ErrUpdate)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), openTimeout)
	s, err := c.open(ctx, header{Op: "carrier", Home: home, Token: t, Resume: r.Header.Get(anonshare.ResumeHeader) == "1"})
	cancel()
	var a *link.Abort
	switch {
	case errors.As(err, &a) && a.Code == codeUsed:
		anonshare.WriteError(w, anonshare.ErrUsedOrWrong)
		return
	case err != nil:
		writeNoChain(w, err.Error())
		return
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		_ = s.Reset()
		writeNoChain(w, "this relay cannot switch the connection")
		return
	}
	_ = conn.SetDeadline(time.Time{})
	c.splice(conn, brw.Reader, s)
}

// splice carries the party's conn, read behind its request through rd, and
// the leg s to home, byte for byte, until either ends.
func (c *Chain) splice(conn net.Conn, rd io.Reader, s peerlink.ChainSession) {
	if br, ok := rd.(*bufio.Reader); ok && br.Buffered() > 0 { // frames the party sent behind the request
		b, _ := br.Peek(br.Buffered())
		if _, err := s.Write(b); err != nil {
			_ = conn.Close()
			_ = s.Reset()
			return
		}
	}
	_ = peerlink.Join(conn, budgeted{s, c.cfg.RV.ChainCount})
}

// budgeted is the entry's leg to home, its bytes both ways counted
// against the entry's month budget (anonshare.Rendezvous.ChainCount); a
// count that fails ends the splice.
type budgeted struct {
	peerlink.ChainSession
	count func(n int) error
}

func (b budgeted) Read(p []byte) (int, error) {
	n, err := b.ChainSession.Read(p)
	if cerr := b.count(n); cerr != nil && err == nil {
		err = cerr
	}
	return n, err
}

func (b budgeted) Write(p []byte) (int, error) {
	if err := b.count(len(p)); err != nil {
		return 0, err
	}
	return b.ChainSession.Write(p)
}
