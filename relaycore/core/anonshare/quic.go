// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/nfltr/relaycore/core/stunserve"
	"github.com/nfltr/nfltr/relaycore/platform/handshakes"
	"github.com/nfltr/quic-go"
)

// The carrier over QUIC
// (spec/AnonCarrier.tla): the relay serves the carrier on UDP at its share
// port as a quiclink session whose header is CarrierProto; on it the party
// sends the same GET carrier with Upgrade CarrierProto it sends over TCP,
// and after the 101 the session is the raw frame stream. A party opens its
// carrier by a race (RFC 8305 section 5): QUIC at once, the HTTPS stream
// after QUICHeadStart or as soon as QUIC failed; the first connection up
// wins (carrierRace) and the other is closed before it sends anything, so
// the relay never sees two carriers of one race. Every reconnect races
// again: the Conn resends across a switch as across any reconnect.

// QUICHeadStart is how long a carrier's QUIC dial runs alone before the
// HTTPS stream races it: QUIC's handshake takes one round trip, TCP's and
// TLS's two, so QUIC wins where UDP passes; where it is blocked the carrier
// costs this much more.
const QUICHeadStart = 100 * time.Millisecond

func (t *tune) quicHeadStart() time.Duration {
	if t != nil && t.headStart != 0 {
		return max(t.headStart, 0)
	}
	return QUICHeadStart
}

// dialQUIC is quic.DialAddr, or over the test's own socket (tune.udp),
// which closes with the connection.
func (t *tune) dialQUIC(ctx context.Context, addr string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
	if t == nil || t.udp == nil {
		return quic.DialAddr(ctx, addr, tc, qc)
	}
	ra, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	pc := t.udp()
	c, err := quic.Dial(ctx, pc, ra, tc, qc)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	context.AfterFunc(c.Context(), func() { _ = pc.Close() })
	return c, nil
}

// quicDialBound bounds a carrier's QUIC dial: the handshake and the
// session. The carrier's answer is waited for (useQUIC).
const quicDialBound = 3 * time.Second

// The spare's retries (spec/AnonCarrier.tla SpareDial): a carrier the
// HTTPS stream won, to a relay that drains, dials QUIC again in the
// background until a spare took the carrier over (offerSpare), the first
// quicRetryFirst after the race's own QUIC dial ended, each wait twice the
// last, at most quicRetries dials: a handshake whose packets were lost past
// quicDialBound (or UDP blocked a moment) no longer leaves the share on
// TCP for its life. The TCP carrier never waits for one (FallbackFree).
const (
	quicRetryFirst = time.Second
	quicRetries    = 5
)

// The QUIC carrier's windows: a session starts at quicWindow and grows to
// quicMaxWindow while its reader keeps up (quiclink's auto-tuning): 16 MiB
// covers 20 MB/s at 800 ms of round trip, a stalled reader's stays small.
// The relay's receive side, a session and its connection both, starts at
// relayWindow and grows to relayMaxWindow at most, the connection's within
// the relay's budget (budget.go). All the sessions of a share's sender ride
// one connection, and an update goes out once a quarter of its window is
// read: 16 MiB carries 126 MB/s at 100 ms (8 MiB: 64, under what a program
// with a connection for each part had there). What a
// window holds is the relay's heap, not the kernel's as on TCP, so the
// first is 128 KiB (512 KiB before), and the two doublings more
// cost no throughput (check-scaling gate 1, 150 ms each way: 11.2 MB/s,
// 11.0 before).
const (
	quicWindow     = 1 << 20
	quicMaxWindow  = 16 << 20
	relayWindow    = 128 << 10
	relayMaxWindow = 16 << 20
)

// The race's sides.
const (
	raceQUIC int32 = 1
	raceTCP  int32 = 2
)

// carrierRace is one carrier dial's race: win lets the first side through
// and refuses the other (spec/AnonCarrier.tla Up, Cancel).
// nonce (a relay that drains: HTTPMailbox.rdrain) names the race to the
// relay (RaceHeader): both sides ask, the relay switches the first and
// refuses the other, so the race is won at the answer, not at the
// connection (a late QUIC answer does not hold the first byte).
type carrierRace struct {
	won   atomic.Int32
	nonce string
}

func (r *carrierRace) win(side int32) bool {
	return r.won.CompareAndSwap(0, side) || r.won.Load() == side
}

// raceKey carries a dial's *carrierRace to the TCP side's dialer
// (carrierHTTP).
type raceKey struct{}

// errLostRace is the side of a race the other side won.
var errLostRace = errors.New("anonshare: the other carrier came up first")

// raced is the TCP side's dial: a connection made after the QUIC side won
// is closed before any byte of the request.
func raced(ctx context.Context, conn net.Conn, err error) (net.Conn, error) {
	if err != nil {
		return nil, err
	}
	if r, ok := ctx.Value(raceKey{}).(*carrierRace); ok && r.nonce == "" && !r.win(raceTCP) {
		_ = conn.Close()
		return nil, errLostRace
	}
	return conn, nil
}

// quicAddr is the relay's QUIC address for Base (its host and port, 443
// without one; port, the one the relay named in its answer, where > 0);
// false: Base is not https (QUIC has no plaintext).
func (c *Client) quicAddr(named int) (host, addr string, ok bool) {
	u, err := url.Parse(c.Base)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return "", "", false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if named > 0 && named < 65536 {
		port = strconv.Itoa(named)
	}
	return u.Hostname(), net.JoinHostPort(u.Hostname(), port), true
}

// quicTLS is the carrier's TLS over QUIC: the HTTPS stream's roots and
// server name, TLS 1.3 (QUIC's), quiclink's ALPNs.
func (c *Client) quicTLS(host string) *tls.Config {
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	rt := hc.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS13}
	if tr, ok := rt.(*http.Transport); ok && tr.TLSClientConfig != nil {
		tc = tr.TLSClientConfig.Clone()
		tc.MinVersion = tls.VersionTLS13
	}
	tc.NextProtos = []string{quiclink.ALPNEndAck}
	if tc.ServerName == "" {
		tc.ServerName = host
	}
	return tc
}

// raceNonce is the race's nonce in ctx (RaceHeader), "" outside a
// race the relay decides (carrierRequest).
func raceNonce(ctx context.Context) string {
	if r, ok := ctx.Value(raceKey{}).(*carrierRace); ok {
		return r.nonce
	}
	return ""
}

// raceCarrier opens a carrier by the race: the first up of QUIC and the
// HTTPS stream (spec/AnonCarrier.tla Race). broke and err as dial's: the
// relay's refusal on either side is its answer (an answer that did not
// switch waits for the other side, unswitched); with both failing, the
// HTTPS stream's error stands (QUIC's when TCP never dialled).
func (m *HTTPMailbox) raceCarrier() (*clientCarrier, bool, error) {
	type res struct {
		c     *clientCarrier
		broke bool
		err   error
	}
	r := &carrierRace{}
	if m.rdrain {
		r.nonce = newNonce()
	}
	qctx, qcancel := context.WithCancel(m.network()) // QUIC's dial only: a carrier it made outlives it
	th := &tcpHold{raced: true}                      // the TCP side's connection, measured if it wins (rerace)
	tctx, tcancel := context.WithCancel(context.WithValue(context.WithValue(m.network(), raceKey{}, r), tcpKey{}, th))
	qch, tch := make(chan res, 1), make(chan res, 1)
	qdone := make(chan struct{})
	// decides: x ends the race (a carrier, or the relay's answer)
	decides := func(x res) bool { return x.c != nil || !x.broke && !unswitched(x.err) }
	var qres res // QUIC's, read by the TCP side once qdone is closed
	go func() {
		c, broke, err := m.dialQUIC(qctx, r)
		qres = res{c, broke, err}
		qch <- qres
		close(qdone)
	}()
	cl := m.client()
	raceable := cl.carrierHTTP() != nil && cl.h1race && !m.quicFirst.Load()
	go func() {
		if raceable { // the TCP side's dialer takes part in the race
			t := time.NewTimer(cl.tune.quicHeadStart())
			defer t.Stop()
			select {
			case <-t.C:
			case <-qdone:
			case <-tctx.Done():
			}
		} else { // it cannot be refused once up: only after QUIC failed
			select {
			case <-qdone:
			case <-tctx.Done():
			}
		}
		quicDecided := false // the relay's answer over QUIC is the race's (red before: the TCP side woke at qdone before the loop's tcancel and asked again, TestQUICCarrierRefusal)
		select {
		case <-qdone:
			quicDecided = decides(qres)
		default:
		}
		if tctx.Err() != nil || r.won.Load() == raceQUIC || quicDecided {
			tch <- res{nil, true, errLostRace}
			return
		}
		c, broke, err := m.dialTCP(tctx)
		tch <- res{c, broke, err}
	}()
	var q, t *res
	for q == nil || t == nil {
		select {
		case x := <-qch:
			q = &x
		case x := <-tch:
			t = &x
		}
		switch {
		case q != nil && decides(*q):
			qcancel()
			tcancel() // the TCP side, still dialling, ends
			if t == nil {
				go func() {
					if x := <-tch; x.c != nil { // never: the race refused it
						x.c.kill()
					}
				}()
			}
			return q.c, q.broke, q.err
		case t != nil && decides(*t):
			if t.c != nil && r.nonce != "" {
				r.win(raceTCP) // the relay switched it: QUIC's request is refused
			}
			if t.c != nil {
				t.c.stop = tcancel // the carrier's request lives with it
				if !m.sel {        // Select moved once already: TCP won the reconnect, no second migration (OneMigration)
					go m.spareLoop(t.c, qdone)
				}
				if !m.rdrain { // no takeover: nothing else moves it to QUIC
					go m.rerace(t.c, th, qdone)
				}
				tlm("race-tcp-won sel=", m.sel, " q-pending=", q == nil)
			} else {
				tcancel()
			}
			if q == nil && t.c != nil { // QUIC goes on: up within its bound, it takes over (offerSpare)
				go func() {
					if x := <-qch; x.c != nil { // never: the race refused it
						x.c.kill()
					}
					qcancel()
				}()
			} else {
				qcancel()
				if q == nil {
					go func() {
						if x := <-qch; x.c != nil { // never: the race refused it
							x.c.kill()
						}
					}()
				}
			}
			return t.c, t.broke, t.err
		}
	}
	tcancel()
	qcancel()
	if errors.Is(t.err, errLostRace) {
		return nil, q.broke, q.err
	}
	return nil, t.broke, t.err
}

// dialQUIC opens the carrier over QUIC: a quiclink session to the relay
// (its own Node: the connection lives as long as the carrier), the carrier
// request on it once the race is won, the relay's answer.
func (m *HTTPMailbox) dialQUIC(ctx context.Context, r *carrierRace) (*clientCarrier, bool, error) {
	qs, addr, broke, err := m.quicSession(ctx)
	if err != nil {
		return nil, broke, err
	}
	if r.nonce != "" {
		return m.raceQUIC(qs, r, addr)
	}
	if !r.win(raceQUIC) {
		m.quicUp.Store(true) // QUIC reaches the relay (rerace)
		m.offerSpare(qs)
		return nil, true, errLostRace
	}
	return m.useQUIC(qs)
}

// quicSession is a QUIC session to the relay's carrier port (its own
// Node: the connection lives as long as the session), within
// quicDialBound; broke: the dial failed (else the Node was refused).
func (m *HTTPMailbox) quicSession(ctx context.Context) (qs *quicStream, addr string, broke bool, err error) {
	cl := m.client() // one Client for the whole dial: the mailbox may move home meanwhile (toHome)
	host, addr, _ := cl.quicAddr(m.quicPort)
	tc := cl.quicTLS(host)
	ctx, cancel := context.WithTimeout(ctx, quicDialBound)
	defer cancel()
	var conn atomic.Pointer[quic.Conn] // the relay's proofs are for its TLS (proof.go)
	n, err := quiclink.New(quiclink.Config{
		Dial: func(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
			c, err := cl.tune.dialQUIC(ctx, addr, tc, qc)
			conn.Store(c)
			return c, err
		},
		Window:    quicWindow,
		MaxWindow: quicMaxWindow,
	})
	if err != nil {
		return nil, addr, false, err
	}
	s, err := n.Open(ctx, addr, []byte(CarrierProto))
	if err != nil {
		go drainNode(ctx, n)
		return nil, addr, true, err
	}
	qs = &quicStream{Session: s, n: n, rd: bufio.NewReader(s), conn: conn.Load()}
	if cl.Pin != "" { // the relay proves its identity key on the session first (proof.go)
		pctx, cancel := context.WithTimeout(ctx, proofTimeout)
		err := cl.prove(pctx, s, qs.rd, qs.tls())
		cancel()
		if err != nil {
			_ = s.Reset()
			go drainNode(ctx, n)
			return nil, addr, true, err
		}
	}
	return qs, addr, false, nil
}

// spareLoop retries the spare QUIC session while c, a carrier the HTTPS
// stream won, carries the share (quicRetryFirst; spec/AnonCarrier.tla
// SpareDial, SpareFail): once the race's QUIC dial (raced) ended, a dial
// after each wait while no spare waits or asks, at most quicRetries. It
// ends when c ends or was drained (the reconnect's race, or the takeover,
// took over), the share closes, or a relay does not drain (no takeover:
// the spare would be closed). One a mailbox at a time.
func (m *HTTPMailbox) spareLoop(c *clientCarrier, raced <-chan struct{}) {
	if !m.rdrain || !m.retrying.CompareAndSwap(false, true) {
		return
	}
	defer m.retrying.Store(false)
	select {
	case <-raced:
	case <-c.dead:
		return
	case <-m.sctx.Done():
		return
	}
	wait := quicRetryFirst
	if tn := m.client().tune; tn != nil && tn.quicRetry > 0 {
		wait = tn.quicRetry
	}
	for n := 0; n < quicRetries; {
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-c.dead:
			t.Stop()
			return
		case <-m.sctx.Done():
			t.Stop()
			return
		}
		if c.drained.Load() || m.closing.Load() {
			return
		}
		if m.hasSpare() || m.takingOver() { // one waits for the first REC, or asks now: not a retry
			continue
		}
		n++
		wait *= 2
		qs, _, _, err := m.quicSession(m.network())
		tlm("spare-retry n=", n, " err=", err)
		if err == nil {
			m.offerSpare(qs)
		}
	}
}

// rerace watches a carrier TCP won from a relay that takes no carrier
// over (!rdrain: a chained carrier's, its entry relay saying no "drain"): neither the spare nor a takeover can move it, so on a
// lossy path it would crawl at TCP's rate for the whole share. Once the
// race's QUIC side reached the relay (quicUp) and the connection measures
// bad (watchPath), the carrier is cut, once a mailbox: the reconnect goes
// to the same relay (recut: a chained carrier is not switched to the
// code's relay, as a break would be) and waits for QUIC (quicFirst) and the Conn resends what the cut lost (resends;
// without a Conn nothing is cut). UDP that does not reach the relay
// leaves TCP the path.
func (m *HTTPMailbox) rerace(c *clientCarrier, h *tcpHold, qdone <-chan struct{}) {
	select {
	case <-qdone:
	case <-c.dead:
		return
	case <-m.sctx.Done():
		return
	}
	if !m.quicUp.Load() {
		return
	}
	var sc syscall.Conn
	if p := h.conn.Load(); p != nil {
		sc = socketOf(*p)
	}
	ctx, cancel := context.WithCancel(m.sctx)
	defer cancel()
	go func() {
		select {
		case <-c.dead:
		case <-ctx.Done():
		}
		cancel()
	}()
	why := "no TCP_INFO here: unmeasured"
	tn := m.client().tune
	if _, ok := tn.statOf(sc); ok {
		if why = watchPath(ctx, nil, sc, tn); why == "" {
			return
		}
	}
	if !m.resends.Load() || m.closing.Load() || !m.quicFirst.CompareAndSwap(false, true) {
		return
	}
	tlm("rerace ", why)
	m.recut.Store(true)
	c.kill()
}

// dialSelect is Select's carrier before a migration (spec/AnonCarrier.tla
// Race with Select): the HTTPS stream alone, its connection measured by
// selectLoop.
func (m *HTTPMailbox) dialSelect() (*clientCarrier, bool, error) {
	h := &tcpHold{}
	c, broke, err := m.dialTCP(context.WithValue(m.network(), tcpKey{}, h))
	if c != nil {
		m.watchTCP(c, h)
	}
	return c, broke, err
}

// watchTCP starts Select's watch of c, its HTTPS stream carrier (h: its
// connection): QUIC takes c over once its path measures bad (selectLoop).
func (m *HTTPMailbox) watchTCP(c *clientCarrier, h *tcpHold) {
	var sc syscall.Conn
	if p := h.conn.Load(); p != nil {
		sc = socketOf(*p)
	}
	c.sel = make(chan struct{}, 1)
	go m.selectLoop(c, sc)
}

// selectLoop watches Select's TCP carrier c (spec/AnonCarrier.tla
// Measure): its own TCP_INFO past selectWarmup (watchPath), or the relay's
// NoticeMigrate (the relay sends on the receiver's leg and sees its
// loss). Bad, or no TCP_INFO on this system (unmeasured: QUIC, as the race
// would), the carrier migrates: a QUIC session, the spare, takes the end
// over (offerSpare, takeover; the first REC waited for as there), retried
// as spareLoop's while c flows; a QUIC dial that fails leaves c as it is
// (SpareFail). Once moved, never back (NeverBack: dialUpgrade races).
func (m *HTTPMailbox) selectLoop(c *clientCarrier, sc syscall.Conn) {
	ctx, cancel := context.WithCancel(m.sctx)
	defer cancel()
	go func() {
		select {
		case <-c.dead:
		case <-c.drainc:
		case <-ctx.Done():
		}
		cancel()
	}()
	why := "the path was measured bad before this carrier"
	tn := m.client().tune
	switch _, ok := tn.statOf(sc); {
	case m.bad.Load():
	case !ok:
		why = "no TCP_INFO here: unmeasured"
	default:
		if why = watchPath(ctx, c.sel, sc, tn); why == "" {
			return
		}
	}
	m.why.CompareAndSwap(nil, &why)
	m.bad.Store(true)
	tlm("select-bad ", why)
	if qs, _, _, err := m.quicSession(ctx); err == nil {
		m.offerSpare(qs)
	} else {
		if tlm("select-quic-fail ", err); ctx.Err() == nil && !m.noQUIC.Swap(true) {
			close(m.noquicc)
		}
	}
	now := make(chan struct{})
	close(now)
	m.spareLoop(c, now)
}

// takingOver: a takeover asks, or its answered carrier waits for the
// drain's end.
func (m *HTTPMailbox) takingOver() bool {
	m.qmu.Lock()
	defer m.qmu.Unlock()
	return m.tkDone != nil || m.next != nil
}

// raceQUIC is dialQUIC's side of a race won at the answer (a relay that
// drains): the request with the race's nonce, unless the HTTPS stream was
// switched already; the relay's answer is waited for as useQUIC's. A side
// that lost (the relay switched the HTTPS stream) leaves the connection a
// spare on a fresh session (offerSpare).
func (m *HTTPMailbox) raceQUIC(qs *quicStream, r *carrierRace, addr string) (*clientCarrier, bool, error) {
	if r.won.Load() == raceTCP {
		m.offerSpare(qs)
		return nil, true, errLostRace
	}
	_ = qs.SetDeadline(time.Now().Add(Abandon))
	on := m.network()
	stop := context.AfterFunc(on, func() { _ = qs.SetDeadline(time.Now()) })
	c, broke, err := m.upgrade(on, qs, r.nonce, false)
	stopped := stop()
	switch {
	case err == nil && stopped && r.win(raceQUIC):
		_ = qs.SetDeadline(time.Time{})
		return c, false, nil
	case err == nil:
		c.kill()
		return nil, true, errLostRace
	case errors.Is(err, errLostRace) && stopped:
		ctx, cancel := context.WithTimeout(m.sctx, quicDialBound)
		defer cancel()
		s2, oerr := qs.n.Open(ctx, addr, []byte(CarrierProto))
		_ = qs.Session.Close() // the connection lives on in s2
		if oerr != nil {
			go drainNode(context.Background(), qs.n)
			return nil, true, err
		}
		m.offerSpare(&quicStream{Session: s2, n: qs.n, rd: bufio.NewReader(s2), conn: qs.conn})
		return nil, true, err
	}
	_ = qs.Close()
	return nil, broke, err
}

// newNonce is a race's name: 16 random bytes, hex.
func newNonce() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// useQUIC asks for the end on the QUIC session qs; qs is closed unless it
// became the carrier. Once the request is out the relay may give it the
// end at any time, so its answer is waited for while the session lives
// (Abandon at most: by then the relay closed a share whose end had no
// carrier; or the mailbox's Close, or a change of the device's network): a starved relay
// answers late, and a request given up at a timer let that late answer
// take the end from the carrier opened next, the frames on both lost
// (spec/CarrierDrain.tla Answer, mutant abandon). An answer not read
// counts as a break at the next carrier (abandoned): the relay may have
// written frames to qs.
func (m *HTTPMailbox) useQUIC(qs *quicStream) (*clientCarrier, bool, error) {
	_ = qs.SetDeadline(time.Now().Add(Abandon))
	on := m.network()
	stop := context.AfterFunc(on, func() { _ = qs.SetDeadline(time.Now()) })
	c, broke, err := m.upgrade(on, qs, "", false)
	if !stop() || err != nil {
		_ = qs.Close()
		if err == nil { // the relay gave it the end, and nobody reads it
			m.abandoned.Store(true)
			return nil, m.sctx.Err() == nil, context.Cause(on)
		}
		return nil, broke, err
	}
	_ = qs.SetDeadline(time.Time{})
	return c, false, nil
}

// offerSpare keeps a QUIC session that came up after the HTTPS stream won
// the race (a lost Initial packet outlasted the head start; the share would
// stay on TCP's CUBIC): it asks for the end while the TCP carrier flows
// (takeover; spec/CarrierDrain.tla). Only once a REC came (read): the
// handshake's frames are not records, nothing resends one a switch loses.
// Closed when the mailbox is closing or holds one already, and with a
// relay that does not drain carriers itself (rdrain: no takeover there).
func (m *HTTPMailbox) offerSpare(qs *quicStream) {
	m.qmu.Lock()
	if !m.rdrain || m.spare != nil || m.closing.Load() || m.sctx.Err() != nil || m.sel && m.moved.Load() { // Select: one migration (OneMigration)
		tlm("spare-refused rdrain=", m.rdrain, " spare=", m.spare != nil, " moved=", m.moved.Load())
		m.qmu.Unlock()
		_ = qs.Close()
		return
	}
	m.spare = qs
	m.qmu.Unlock()
	ctx, cancel := context.WithTimeout(m.sctx, quicDialBound)
	defer cancel()
	if c, err := m.carrier(ctx); err == nil && !c.quic && m.recs.Load() && !m.closing.Load() {
		m.takeover(c)
	}
}

// takeover asks for the end on the spare QUIC session while c flows
// (spec/CarrierDrain.tla NewAsk): the answer is waited for as useQUIC's,
// c carrying the share meanwhile; answered, the new carrier is next and c
// is drained (PAnswer: DRAIN, the reconnect takes next once c's reader
// read it to its end); refused or gone, the session is closed and c goes
// on (Die: a relay that took it writes on c again).
func (m *HTTPMailbox) takeover(c *clientCarrier) {
	m.qmu.Lock()
	qs := m.spare
	if qs == nil || m.tkDone != nil || m.next != nil {
		m.qmu.Unlock()
		return
	}
	m.spare = nil
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(m.sctx)
	m.tkDone, m.tkStop = done, cancel
	m.qmu.Unlock()
	defer func() {
		cancel()
		m.qmu.Lock()
		m.tkDone, m.tkStop = nil, nil
		m.qmu.Unlock()
		close(done)
	}()
	_ = qs.SetDeadline(time.Now().Add(Abandon)) // the answer waited for while c flows
	stop := context.AfterFunc(ctx, func() { _ = qs.SetDeadline(time.Now()) })
	nc, _, err := m.upgrade(ctx, qs, "", true)
	tlm("takeover err=", err)
	if !stop() || err != nil {
		_ = qs.Close()
		if nc != nil {
			nc.kill()
		}
		return
	}
	_ = qs.SetDeadline(time.Time{})
	m.qmu.Lock()
	m.next = nc
	m.qmu.Unlock()
	m.drain(c)
}

// waitTakeover is the takeover's carrier for the reconnect: the one in
// flight waited for (quicDialBound at most, then given up: the relay
// writes on the carrier it held again), then next (nil: none).
func (m *HTTPMailbox) waitTakeover() *clientCarrier {
	m.qmu.Lock()
	done, stop := m.tkDone, m.tkStop
	m.qmu.Unlock()
	if done != nil {
		t := time.NewTimer(quicDialBound)
		select {
		case <-done:
		case <-t.C:
			stop()
			<-done
		}
		t.Stop()
	}
	return m.takeNext()
}

// takeNext is the takeover's answered carrier, if any (nil: none).
func (m *HTTPMailbox) takeNext() *clientCarrier {
	m.qmu.Lock()
	defer m.qmu.Unlock()
	nc := m.next
	m.next = nil
	return nc
}

// hasSpare: a spare QUIC session waits (offerSpare).
func (m *HTTPMailbox) hasSpare() bool {
	m.qmu.Lock()
	defer m.qmu.Unlock()
	return m.spare != nil
}

// takeSpare is the spare QUIC session, if any (nil: none).
func (m *HTTPMailbox) takeSpare() *quicStream {
	m.qmu.Lock()
	defer m.qmu.Unlock()
	qs := m.spare
	m.spare = nil
	return qs
}

// upgrade sends the carrier request on qs and reads the relay's answer:
// its 101 switches qs to the frame stream.
// race names the request's race (RaceHeader); takeover asks for the end
// while the current carrier flows (DrainHeader). Neither's answer not read
// loses anything (the relay serves the old carrier as it was, or refuses
// the race's other side), so only a bare request is counted as abandoned.
func (m *HTTPMailbox) upgrade(ctx context.Context, qs *quicStream, race string, takeover bool) (*clientCarrier, bool, error) {
	req, err := carrierRequest(ctx, m.client(), m.kind, m.tok)
	if err != nil {
		return nil, false, err
	}
	if race != "" {
		req.Header.Set(RaceHeader, race)
	}
	if takeover {
		req.Header.Set(DrainHeader, drainTakeover)
	}
	bare := race == "" && !takeover
	if err := req.Write(qs.Session); err != nil {
		if bare {
			m.abandoned.Store(true) // it may have gone out: the relay may hold the end with qs
		}
		return nil, true, err
	}
	resp, err := http.ReadResponse(qs.rd, req)
	if err != nil {
		if bare {
			m.abandoned.Store(true) // its answer not read: the relay may hold the end with qs
		}
		return nil, true, err
	}

	if resp.StatusCode == http.StatusSwitchingProtocols {
		if !strings.EqualFold(resp.Header.Get("Upgrade"), CarrierProto) {
			return nil, false, errNoUpgrade
		}
		return m.newCarrier(qs, true), false, nil
	}
	defer resp.Body.Close()
	_, broke, err := refused(resp)
	return nil, broke, err
}

// quicStream is a QUIC carrier: its session's bytes (the reader holds what
// followed the 101), its Node closed with it.
type quicStream struct {
	peerlink.Session
	n    *quiclink.Node
	rd   *bufio.Reader
	once sync.Once
	conn *quic.Conn // the connection the relay's answers prove its key for
}

// tls is qs's connection's TLS state (nil: none known).
func (q *quicStream) tls() *tls.ConnectionState {
	if q.conn == nil {
		return nil
	}
	cs := q.conn.ConnectionState().TLS
	return &cs
}

func (q *quicStream) Read(p []byte) (int, error) { return q.rd.Read(p) }

func (q *quicStream) Close() error {
	err := q.Session.Close()
	q.once.Do(func() { go drainNode(context.Background(), q.n) })
	return err
}

// drainNode closes a carrier's Node within a second of ctx (its values,
// not its end: callers run it in its own goroutine, so the connection's
// close goes out without holding them).
func drainNode(ctx context.Context, n *quiclink.Node) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	_ = n.Drain(ctx)
}

// QUICCarriers is the relay's side of the carrier over QUIC: a quiclink
// Node on the share port's UDP socket whose sessions with header
// CarrierProto go to an HTTP handler (the relay's carrier route; the
// session is its connection, hijacked at the 101 as a TCP one is).
type QUICCarriers struct {
	node    *quiclink.Node
	tr      *quic.Transport // on the share port's socket: the Node's listener, Close ends it
	budget  *quicBudget     // nil: none
	ln      *sessionListener
	srv     *http.Server
	conns   *sync.Map // peer (ServedPeer's) -> its *quic.Conn while it lives
	tlsOf   sync.Map  // a carrier session -> its connection's TLS state, for Prove
	grantOf sync.Map  // a carrier session -> its connection's grant, for the keep's charge
	// session is QUICConfig.Session.
	session func(peer string, header []byte, s peerlink.Session) bool
	named   *sync.Map // the name of a QUICConfig.Named connection -> its *quic.Conn while it lives
	waits   *sync.Map // peer -> the timer that closes its connection unless a carrier's session comes (openWait)
}

// openWait is how long a leg may live, its handshake finished, before it
// opens its carrier's session: it holds its part of the pool meanwhile.
const openWait = 10 * time.Second

// QUICConfig is the relay's QUIC carriers' settings.
type QUICConfig struct {
	// PacketConn is the UDP socket (the share port's); TLS its
	// certificate (the share host's).
	PacketConn net.PacketConn
	TLS        *tls.Config
	// Other answers connections of other ALPNs on the socket (QAD's), by
	// ALPN; each is handed its connection and closes it.
	Other map[string]func(*quic.Conn)
	// ALPNs are further protocols whose sessions ride this Node (the
	// clients' data connection over QUIC): Peer names a connection of
	// one (ok false: a carrier's), and Session is offered every session
	// before the carriers and reports whether it took it.
	ALPNs   []string
	Peer    func(*quic.Conn) (name string, ok bool)
	Session func(peer string, header []byte, s peerlink.Session) bool
	// Named are the protocols whose connections the relay opens sessions
	// on (an agent link's), by ALPN: each is handed its connection and
	// names it for Node().Open, or refuses it with an error, which closes
	// it. A session its peer opens is reset.
	Named map[string]func(*quic.Conn) (name string, err error)
	// Budget is the QUIC legs' pool (Limits.QUICPool of BoxBudget): each
	// connection is charged 3.25 MiB and its window's growth (budget.go;
	// 0: no pool, each connection's window fixed at 16 first windows); a
	// connection it cannot hold is refused, and the party's carrier stays
	// on the HTTPS stream.
	Budget int64
}

// ListenQUIC makes the relay's QUIC carriers on cfg.PacketConn; Serve
// starts them with h (the carrier route only).
func ListenQUIC(cfg QUICConfig) (*QUICCarriers, error) {
	tc := cfg.TLS.Clone()
	tc.MinVersion = tls.VersionTLS13
	tc.NextProtos = []string{quiclink.ALPNEndAck}
	for p := range cfg.Other {
		tc.NextProtos = append(tc.NextProtos, p)
	}
	for p := range cfg.Named {
		tc.NextProtos = append(tc.NextProtos, p)
	}
	tc.NextProtos = append(tc.NextProtos, cfg.ALPNs...)
	ln := &sessionListener{ch: make(chan net.Conn), done: make(chan struct{}), addr: cfg.PacketConn.LocalAddr()}
	var open handshakes.Open
	tr := &quic.Transport{Conn: cfg.PacketConn, VerifySourceAddress: open.Verify, ConnContext: open.ConnContext}
	var b *quicBudget
	var connWindow func(*quic.Conn, uint64) bool
	if cfg.Budget > 0 {
		b = newQUICBudget(cfg.Budget)
		connWindow = b.grow
		tr.ConnContext = func(ctx context.Context, i *quic.ClientInfo) (context.Context, error) {
			ctx, err := b.connContext(ctx, i)
			if err != nil {
				return nil, err
			}
			return open.ConnContext(ctx, i)
		}
	}
	conns, named, waits := &sync.Map{}, &sync.Map{}, &sync.Map{}
	n, err := quiclink.New(quiclink.Config{
		Transport: tr,
		TLS:       tc,
		ServedPeer: func(q *quic.Conn) (string, error) {
			handshakes.Done(q)
			if f, ok := cfg.Other[q.ConnectionState().TLS.NegotiatedProtocol]; ok {
				f(q)
				return "", errOtherALPN
			}
			if f, ok := cfg.Named[q.ConnectionState().TLS.NegotiatedProtocol]; ok {
				name, err := f(q)
				if err == nil {
					named.Store(name, q)
					go func() { <-q.Context().Done(); named.CompareAndDelete(name, q) }()
				}
				return name, err
			}
			if cfg.Peer != nil {
				if name, ok := cfg.Peer(q); ok {
					return name, nil
				}
			}
			peer := q.RemoteAddr().String()
			conns.Store(peer, q)
			wait := time.AfterFunc(openWait, func() { _ = q.CloseWithError(quiclink.CodeDone, "no carrier") })
			waits.Store(peer, wait)
			go func() {
				<-q.Context().Done()
				wait.Stop()
				waits.CompareAndDelete(peer, wait)
				conns.CompareAndDelete(peer, q)
			}()
			return peer, nil
		},
		Window:     relayWindow,
		MaxWindow:  relayMaxWindow,
		ConnWindow: connWindow,
	})
	if err != nil {
		return nil, err
	}
	return &QUICCarriers{node: n, tr: tr, ln: ln, budget: b, conns: conns, session: cfg.Session, named: named, waits: waits}, nil
}

// Node is the carriers' Node, for sessions toward the connections of
// QUICConfig.Named; its Drain is Close's alone.
func (q *QUICCarriers) Node() *quiclink.Node { return q.node }

// Room: the QUIC pool holds one more leg now (true without a pool). A
// relay asks it before it tells a TCP leg to move to QUIC; a leg it would
// not hold stays on TCP. The accept is still the one check that decides.
func (q *QUICCarriers) Room() bool { return q.budget == nil || q.budget.room() }

// errOtherALPN closes a connection Other answered.
var errOtherALPN = errors.New("anonshare: answered on another ALPN")

// Serve serves the carriers with h until Close.
func (q *QUICCarriers) Serve(h http.Handler) error {
	q.srv = &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context { // Prove's TLS state (proof.go)
			if g, ok := q.grantOf.Load(c); ok { // the keep's charge (budget.go keepFree)
				ctx = context.WithValue(ctx, chargeKey{}, chargeOf{b: q.budget, g: g.(*grant)})
			}
			if cs, ok := q.tlsOf.Load(c); ok {
				return withTLS(ctx, cs.(*tls.ConnectionState))
			}
			return ctx
		},
		ConnState: func(c net.Conn, st http.ConnState) {
			if st == http.StateClosed || st == http.StateHijacked {
				q.tlsOf.Delete(c)
				q.grantOf.Delete(c)
			}
		}}
	go func() { _ = q.srv.Serve(q.ln) }()
	go stunserve.ServeNonQUIC(context.Background(), q.tr) // the share port's STUN (relaylist Relay.STUN), until Close
	return q.node.Serve(func(peer string, header []byte, s peerlink.Session) {
		if _, ok := q.named.Load(peer); ok {
			_ = s.Reset()
			return
		}
		if q.session != nil && q.session(peer, header, s) {
			return
		}
		if string(header) != CarrierProto {
			_ = s.Reset()
			return
		}
		if w, ok := q.waits.Load(peer); ok {
			w.(*time.Timer).Stop()
		}
		if qc, ok := q.conns.Load(peer); ok {
			cs := qc.(*quic.Conn).ConnectionState().TLS
			q.tlsOf.Store(s, &cs)
			if g, ok := qc.(*quic.Conn).Context().Value(grantKey{}).(*grant); ok && q.budget != nil {
				q.grantOf.Store(s, g)
			}
		}
		select {
		case q.ln.ch <- s.(net.Conn):
		case <-q.ln.done:
			q.tlsOf.Delete(s)
			q.grantOf.Delete(s)
			_ = s.Reset()
		}
	})
}

// Close ends the QUIC carriers: the listener at once, the connections once
// ctx ends.
func (q *QUICCarriers) Close(ctx context.Context) error {
	q.ln.close()
	err := q.node.Drain(ctx)
	_ = q.tr.Close()
	if q.srv != nil {
		_ = q.srv.Close()
	}
	return err
}

// sessionListener is a net.Listener of the QUIC carriers' sessions.
type sessionListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
	addr net.Addr
}

func (l *sessionListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *sessionListener) close() { l.once.Do(func() { close(l.done) }) }

func (l *sessionListener) Close() error   { l.close(); return nil }
func (l *sessionListener) Addr() net.Addr { return l.addr }

var _ io.ReadWriteCloser = (*quicStream)(nil)
