// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/internal/quicfirst"
	"github.com/nfltr/nfltr/relay/client/internal/relaydial"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/tlsend"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// Sessions to a capability address (nf1...): at the address's relay only, over a
// data connection of their own with no credential, through the agent's
// rendezvous answer, TLS pinned to the address and the secret's proof
// (nf1.ClientTLS). With DialOptions.Direct the session is framed for direct
// paths when the listener's signed answer says it takes them (nf1-direct):
// pathswitch inside the session's TLS, each later epoch a channel of its own.
// Its errors are the rendezvous decision's section 6. An nf1 dial returns
// with its answer taken (Early does not apply) and is always end-to-end
// encrypted. Its ClientHello goes with the open, the answers taken before TLS
// reads (nf1.AnswerConn: one round trip through the relay and the agent less):
// it offers the framing wherever this side wants direct paths, and the session
// is framed only when the signed answer takes them and the TLS chose it
// (spec/FirstWords.tla ProofAfterAnswer, SameFraming).

// dialNF1 opens one session to t's address.
func (d *Dialer) dialNF1(ctx context.Context, t Target, o DialOptions) (*Conn, error) {
	if o.Plain {
		return nil, usage("an nf1 address is always end-to-end encrypted: Plain does not apply")
	}
	if o.Message && (t.datagram || len(o.First) > nf1.MaxMessage) {
		return nil, usage(fmt.Sprintf("a message is a stream session of at most %d bytes", nf1.MaxMessage))
	}
	addr := t.Address
	offer := o.Direct != DirectOff && !o.Message // the framing, for direct paths or to attach again
	mode := o.Direct
	var control *agent.NF1Early // the direct paths' first control session, beside this dial (nil: none)
	if offer && mode == DirectOn {
		control = d.nf1EarlyControl(ctx, addr)
	}
	up := false
	defer func() {
		if control != nil { // no session took it: refused, failed, or relayed only
			control.Drop()
			if !up {
				d.nf1EarlyAgain(addr)
			}
		}
	}()
	ls, mux, err := d.nf1Open(ctx, addr, false, o.Extra)
	if err != nil {
		return nil, err
	}
	// ctx's end during the dial resets the session, and the reset is
	// written before the data connection closes (dropMux's drain): the
	// listener's side may have accepted the session by then, and a data
	// connection that only closes reads there as a path that broke, which
	// its Close of the session waits out (15 s, or the 30 s of an end
	// nobody acknowledges) though nobody is coming back
	// (TestNF1DialEndedByItsContextResetsTheSession).
	ended := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(ended)
		_ = ls.Reset()
		d.dropMux(mux, true)
	})
	// Every refusal after the open (the answer, the kind, the handshake)
	// closes the session itself, not only its data connection: a session
	// left to the GC is a leak (link debug mode, TestNF1RefusalClosesSession).
	began := time.Now()
	var answered atomic.Bool
	fail := func(err error) (*Conn, error) {
		if !answered.Load() {
			d.nf1Unanswered(ctx, addr, mux, began)
		}
		if !stop() { // ctx ended the dial: the session is reset, its data connection drained
			<-ended
			return nil, err
		}
		if errors.Is(err, nf1.ErrDirectRequired) {
			_ = nf1.AbortDirectRequired(ls) // the agent reads the same reason
		}
		_ = ls.Close()
		d.dropMux(mux, false)
		return nil, err
	}
	c := d.newConn(t, traceOf(ls))
	c.closers = append(c.closers, func(clean bool) { d.dropMux(mux, clean) })
	c.onTCP.Store(d.muxOnTCP(mux))
	c.message = o.Message
	var anon bool                  // served with no account: direct only
	var direct *agent.DirectClient // the session's direct paths (nil: it stays relayed)
	relayed := func() error {
		err := nf1Answered(ctx, ls)
		if answered.Store(err == nil); err == nil {
			d.nf1DidAnswer(ctx, addr, mux)
		}
		if tr := httptrace.ContextClientTrace(ctx); err == nil && tr != nil && tr.GotFirstResponseByte != nil {
			tr.GotFirstResponseByte() // the address's agent took the session: its first sign, round trips before the proof's end
		}
		return err
	}
	ac := nf1.EarlyAnswer(ls, addr, t.datagram, relayed) // its kind check is BIND:cap.kind
	if o.Message {
		ac = nf1.MessageAnswer(ls, addr, relayed)
	}
	if offer {
		ac = nf1.CheckedAnswer(ls, addr, relayed, func(hints []byte) error {
			if err := nf1.CheckKind(hints, t.datagram); err != nil { // BIND:cap.kind
				return err
			}
			anon = nf1.Anonymous(hints)
			if !nf1.TakesDirect(hints) {
				mode = DirectRelayed
			}
			if !nf1.Framed(hints) || anon && mode != DirectOn {
				if anon { // served with no account, yet no direct path: nothing relayed
					return directRequired(fmt.Errorf("the address's agent takes no direct path: %w", nf1.ErrDirectRequired))
				}
				c.onPath(agent.PathEvent{Path: agent.PathRelayed, Reason: agent.ReasonOff})
				return nil
			}
			dc, err := d.nf1Direct(ctx, addr, mode)
			if err != nil && anon {
				return directRequired(fmt.Errorf("no direct-path socket: %w", err))
			}
			if err != nil {
				c.onPath(agent.PathEvent{Path: agent.PathRelayed, Reason: "no_socket"})
			}
			direct = dc
			return nil
		})
	}
	w, bind := tlsend.Wrap(ac)
	framed := false // inside its TLS, for direct paths
	var tc *tls.Conn
	if !offer {
		tc, err = nf1.ClientTLSFirst(ctx, w, addr, o.First)
	} else {
		var verdict func() error
		takes := func() bool { return nf1.Framed(ac.Hints()) }
		if tc, framed, verdict, err = nf1.ClientTLSOffered(ctx, w, addr, takes, o.First); err == nil {
			release := func(error) {}
			if framed {
				// pathswitch inside this TLS (relay spec/proverif/direct_once.pv
				// epoch 0), begun on the proof alone so that First goes right
				// behind it. The session is up, and its direct paths ask, only
				// after the verdict (relay spec/FirstWords.tla).
				c.tc = bind(tc)
				release = c.tc.HoldReads()
				if t.Share || anon {
					c.ds = direct.StartUntold(ls, c.tc)
				} else {
					c.ds = direct.Start(ls, c.tc) // direct nil: a session that never moves (agent.FixedSession)
				}
				if len(o.First) > 0 && !anon {
					_, _ = c.ds.Conn().Write(o.First) // a cut one's error is the verdict's
				}
			}
			err = verdict()
			release(err)
			if err != nil && framed {
				_ = c.ds.Conn().(session).Reset()
			}
		}
	}
	c.anon = nf1.Anonymous(ac.Hints())
	if err != nil && ac.Err() != nil {
		err = ac.Err() // the answers' refusal, not the handshake it ended
	}
	if err != nil {
		return fail(handshakeError(ctx, err))
	}
	if !stop() { // ctx ended as the session opened
		return fail(handshakeError(ctx, ctx.Err()))
	}
	up = true // from here a session that takes no direct path says so of its address: the next dial opens no control session beside it either
	if !anon {
		c.out.Add(int64(len(o.First)))
	}
	if !framed {
		c.tc = bind(tc)
		c.s, c.done = c.tc, ls.Done()
	} else {
		c.s, c.done = c.ds.Conn().(session), c.ds.Done()
		c.peerEnd = true // its Close waits for pathswitch's acknowledgement of the end, sealed by tc
	}
	if direct != nil {
		route := agent.NF1Route{Addr: addr, Open: d.nf1Relayed(addr, o.Extra, &c.onTCP), Anonymous: anon, Early: control, MoveAfter: o.MoveAfter}
		err := c.ds.RunNF1(tc.ConnectionState(), route, mode, c.onPath)
		if err == nil {
			control = nil // the session's
		}
		if err == nil && anon {
			// no byte of the service before the direct path: Dial returns
			// on it, or fails CodeDirectRequired at the direct-path bound
			err = c.ds.WaitDirect(ctx)
		} else if err != nil {
			c.onPath(agent.PathEvent{Path: agent.PathRelayed, Reason: "no_exporter"})
		}
		if err != nil && anon {
			_ = nf1.AbortDirectRequired(ls)
			_ = c.Reset()
			if errors.Is(err, nf1.ErrDirectRequired) || ctx.Err() == nil {
				return nil, directRequired(err)
			}
			return nil, handshakeError(ctx, err)
		}
	}
	if anon && len(o.First) > 0 { // on the direct path, as every byte of the service
		if _, err := c.Write(o.First); err != nil {
			_ = c.Reset()
			return nil, err
		}
	}
	return c, nil
}

// nf1Open opens a session to the address on a data connection of its own,
// answered by the relay; the Dialer owns the connection until dropMux.
// With wait false the relay's answer is not awaited (the caller's
// nf1.AnswerConn takes it).
func (d *Dialer) nf1Open(ctx context.Context, addr capaddr.Address, wait, extra bool) (*dataplane.Session, *dataplane.Mux, error) {
	ls, mux, err := d.nf1OpenOn(ctx, addr, extra)
	if errors.Is(err, link.ErrGoAway) {
		// The relay drains for a restart: open once more on a new data
		// connection to the same address, which the new process takes.
		ls, mux, err = d.nf1OpenOn(ctx, addr, extra)
	}
	if err != nil {
		return nil, nil, err
	}
	if wait {
		began := time.Now()
		if err = nf1Answered(ctx, ls); err != nil {
			d.nf1Unanswered(ctx, addr, mux, began)
		} else {
			d.nf1DidAnswer(ctx, addr, mux)
		}
	}
	if err != nil {
		d.dropMux(mux, false)
		return nil, nil, err
	}
	return ls, mux, nil
}

// nf1DidAnswer is told that a session on mux was answered: over QUIC, the
// relay takes sessions there.
func (d *Dialer) nf1DidAnswer(ctx context.Context, addr capaddr.Address, mux *dataplane.Mux) {
	if d.muxOnTCP(mux) {
		return
	}
	if r := d.nf1Race(context.WithoutCancel(ctx), d.nf1HostPort(addr), nil); r.key != "" {
		quicfirst.Answered(r.failures, r.key, addr.Relay)
	}
}

// nf1Unanswered is told that a session on mux had no answer since began. If
// ctx's time ran out over QUIC, the next dial goes to TCP: the relay may
// answer that connection's pings and nothing else, and a session that lost its
// way re-attaches three times at most before it ends. A relay that answered a
// session over QUIC on this network is not to blame: the address's agent is
// silent (a phone that suspended the app), and would be over TCP.
func (d *Dialer) nf1Unanswered(ctx context.Context, addr capaddr.Address, mux *dataplane.Mux, began time.Time) {
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) || d.muxOnTCP(mux) {
		return
	}
	if r := d.nf1Race(context.WithoutCancel(ctx), d.nf1HostPort(addr), nil); r.key != "" && !quicfirst.HasAnswered(r.failures, r.key, addr.Relay) {
		quicfirst.Failed(r.failures, r.key, began)
	}
}

// nf1Answered is answered for a session to an address.
func nf1Answered(ctx context.Context, ls *dataplane.Session) error {
	err := answered(ctx, ls)
	if e, ok := errors.AsType[*Error](err); ok && e.Reason == relayv1.ErrorReason_ERROR_REASON_E2EE_UNAVAILABLE.String() {
		e.Code, e.Message = CodeRefused, "the relay does not allow end-to-end encrypted sessions: "+e.Message
	}
	return err
}

// nf1OpenOn opens a session to the address on a new data connection, or,
// not an extra one, on the one opened ahead (Ready); one that QUICAgain
// kept comes before both. A control session has one opened ahead of its own.
func (d *Dialer) nf1OpenOn(ctx context.Context, addr capaddr.Address, extra bool) (*dataplane.Session, *dataplane.Mux, error) {
	open := func(mux *dataplane.Mux) (*dataplane.Session, *dataplane.Mux, error) {
		if d.nf1Serving != nil {
			d.nf1Serving(mux)
		}
		ls, err := mux.Open(&pb.TCPData{Nf1Rid: addr.RID[:], E2Ee: true, Answer: true, Nf1Control: relaydial.NF1Control(ctx), Nf1Reattach: relaydial.NF1Reattach(ctx), Instance: relaydial.Instance(ctx).Bytes()})
		if err != nil {
			d.dropMux(mux, false)
			return nil, nil, err
		}
		return ls, mux, nil
	}
	slots := []**readyConn{&d.kept, &d.ready}
	if extra {
		slots = slots[:1]
	}
	if relaydial.NF1Control(ctx) { // no session of its own: the others wait for one
		slots = []**readyConn{&d.readyControl}
	}
	if relaydial.NF1Watch(ctx) {
		slots = nil // nobody waits for it
	}
	for _, slot := range slots {
		if mux := d.takeReady(ctx, slot, d.nf1HostPort(addr)); mux != nil {
			if ls, mux, err := open(mux); err == nil {
				return ls, mux, nil
			} // it ended, or its relay drains: one of its own
		}
	}
	mux, err := d.nf1Upgrade(ctx, addr, extra)
	if err != nil {
		return nil, nil, err
	}
	if d.nf1Serve(mux) == nil {
		return nil, nil, errClosed
	}
	return open(mux)
}

// nf1Serve serves mux, the Dialer's until dropMux; ended closes as it
// does. nil: the Dialer is closed, and mux with it.
func (d *Dialer) nf1Serve(mux *dataplane.Mux) (ended <-chan struct{}) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		_ = mux.Close()
		return nil
	}
	d.nf1Muxs[mux] = struct{}{}
	done := make(chan struct{})
	go func() { defer close(done); _ = mux.Serve(nil) }()
	return done
}

// dropMux ends an nf1 session's data connection: after the session's
// clean end once every frame buffered on it is written (Drain, at most
// muxDrain), so the peer reads the session's end, never a cut
// (TestNF1CloseKeepsWhatWasWritten); else at once.
func (d *Dialer) dropMux(m *dataplane.Mux, clean bool) {
	if clean {
		ctx, cancel := context.WithTimeout(context.Background(), muxDrain)
		_ = m.Drain(ctx)
		cancel()
	}
	_ = m.Close()
	d.mu.Lock()
	delete(d.nf1Muxs, m)
	delete(d.tcpMux, m)
	d.mu.Unlock()
}

// nf1Relayed is the direct paths' way to the address (agent.NF1Route): a
// session whose Close ends its data connection. A control session's returns
// with the relay's answer still out (muxConn.Answered): its mark and its
// ClientHello go with the open. onTCP (nil: nobody asks) gets, at a
// re-attach, whether the session's data connection rides TCP.
func (d *Dialer) nf1Relayed(addr capaddr.Address, extra bool, onTCP *atomic.Bool) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		// a watch takes no session's place among the source's (nf1.source_max)
		ls, mux, err := d.nf1Open(ctx, addr, !relaydial.NF1Control(ctx), extra || relaydial.NF1Watch(ctx))
		if err != nil {
			return nil, err
		}
		if onTCP != nil && relaydial.NF1Reattach(ctx) {
			onTCP.Store(d.muxOnTCP(mux))
		}
		return muxConn{Session: ls, end: func() { d.dropMux(mux, true) }}, nil
	}
}

// muxDrain bounds a clean end's drain of its data connection: one round
// trip to the relay (the GOAWAY's pong) on a live connection; the bound
// is only against a relay that stopped answering.
const muxDrain = 5 * time.Second

// muxConn is a session whose Close ends its own data connection.
type muxConn struct {
	*dataplane.Session
	end func()
}

// Answered waits for the relay's answer to the open.
func (c muxConn) Answered(ctx context.Context) error { return nf1Answered(ctx, c.Session) }

func (c muxConn) Close() error {
	err := c.Session.Close()
	c.end()
	return err
}

// Reset ends it as Close does: the relay cut a re-attached stream with the
// other side's registration, and a session that outlives many of those kept
// each one's data connection, until nf1.source_max refused the next.
func (c muxConn) Reset() error {
	err := c.Session.Reset()
	go c.end()
	return err
}

// nf1EarlyControl opens the control session of the address's first direct
// path beside the session being dialled to it (agent.StartNF1Early), over a
// data connection of its own (Extra: it never takes the session's place at
// the relay); nil when a session to the address has, or is opening, one.
func (d *Dialer) nf1EarlyControl(ctx context.Context, addr capaddr.Address) *agent.NF1Early {
	if !d.nf1EarlyTake(addr.RID) {
		return nil
	}
	return agent.StartNF1Early(lifeCtx{d.life, context.WithoutCancel(ctx)}, agent.NF1Route{Addr: addr, Open: d.nf1Relayed(addr, true, nil)})
}

// nf1EarlyKept is how long an address counts as one with a session: its pair is
// forgotten too (agent's), so a later session asks beside its dial again.
const nf1EarlyKept = time.Hour

// nf1EarlyTake: the address had no session of late, and has one now.
func (d *Dialer) nf1EarlyTake(rid [capaddr.RIDSize]byte) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	maps.DeleteFunc(d.nf1Early, func(_ [capaddr.RIDSize]byte, at time.Time) bool { return now.Sub(at) >= nf1EarlyKept })
	if _, ok := d.nf1Early[rid]; ok || d.closed {
		return false
	}
	d.nf1Early[rid] = now
	return true
}

// lifeCtx is what a dial starts that outlives it: it ends with the Dialer
// (Context, its life) and has the values of the dial's context. Nothing of
// it needs an end of its own: what a context made from it registered at
// the Dialer goes as that context ends, so a Dialer that dials for days
// keeps nothing of each dial (TestNF1EarlyControlLeavesNothingRegistered).
type lifeCtx struct {
	context.Context
	values context.Context // context.WithoutCancel's: values, no end
}

func (c lifeCtx) Value(key any) any { return c.values.Value(key) }

// AfterFunc is what the context package registers a derived context with,
// in place of a goroutine that waits for Done.
func (c lifeCtx) AfterFunc(f func()) func() bool { return context.AfterFunc(c.Context, f) }

// nf1EarlyAgain lets the next dial to the address open one: this one's
// session did not come up.
func (d *Dialer) nf1EarlyAgain(addr capaddr.Address) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.nf1Early, addr.RID)
}

// nf1Direct is the direct paths to addresses at addr's relay, made at the
// first session that asks (its ctx: relaydial.DirectClient): no
// identity of this machine's (the address's secret admits it), QAD at the
// address's relay. One for mode DirectRelayed is another, with no socket.
func (d *Dialer) nf1Direct(ctx context.Context, addr capaddr.Address, mode DirectMode) (*agent.DirectClient, error) {
	hostport := d.nf1HostPort(addr)
	key := hostport
	if mode == DirectRelayed {
		key += " " + string(mode)
	}
	return d.directClient(key, func() (*agent.DirectClient, error) {
		var mon agent.NetMonitor
		dev := agent.DeviceNetFrom(ctx)
		if relaydial.UDPFrom(ctx) == nil && mode != DirectRelayed { // on a test's in-memory network: none
			mon = netMonitor()
		}
		change := d.relayChanged
		if dev != nil {
			change = func() { d.relayChangedOn(dev.Addrs) }
		}
		ctx = relaydial.WithNames(ctx, d.names)
		if d.cfg.PathLog != nil {
			ctx = relaydial.WithPathLog(ctx, d.cfg.PathLog)
		}
		dc, err := relaydial.DirectClient(ctx, agent.DirectClientConfig{
			QADTLS:     func(string) *tls.Config { return d.nf1TLS(hostport) },
			OwnQAD:     hostport,
			NetMonitor: mon,
			NetChange:  change,
			Remaining:  d.cfg.Remaining,
			Detach:     d.cfg.Detach,
			RelayOnly:  mode == DirectRelayed,
		})
		if err != nil {
			return nil, err
		}
		return dc.(*agent.DirectClient), nil
	})
}

// nf1HostPort is the address's relay with its port (443, or 80 for a
// plaintext relay, when it names none).
func (d *Dialer) nf1HostPort(addr capaddr.Address) string {
	if _, _, err := net.SplitHostPort(addr.Relay); err == nil {
		return addr.Relay
	}
	port := "443"
	if d.cfg.Plaintext {
		port = "80"
	}
	return net.JoinHostPort(strings.Trim(addr.Relay, "[]"), port)
}

// nf1TLS verifies the address's relay: Config.RelayTLS when it is
// Config.Relay (or no Relay is set), else the system roots. The session's
// security rests on the pin and the proof, not on it.
func (d *Dialer) nf1TLS(hostport string) *tls.Config {
	if d.cfg.Relay == "" || sameRelay(hostport, d.cfg.Relay) {
		return d.relayTLS(hostport)
	}
	host, _, _ := net.SplitHostPort(hostport)
	return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
}

// sameRelay: a and b name one relay; the HTTPS port 443 is the same as
// none.
func sameRelay(a, b string) bool {
	norm := func(s string) string { return strings.ToLower(strings.TrimSuffix(s, ":443")) }
	return norm(a) == norm(b)
}

// nf1Upgrade makes a data connection to the address's relay with no
// credential (extra: DialOptions.Extra).
func (d *Dialer) nf1Upgrade(ctx context.Context, addr capaddr.Address, extra bool) (*dataplane.Mux, error) {
	hostport := d.nf1HostPort(addr)
	unreachable := func(err error) error {
		return &Error{Code: CodeUnreachable, Message: fmt.Sprintf("relay %s: %v", addr.Relay, err), Err: errors.Join(nf1.ErrUnreachable, err),
			Unopened: relayDialFailed(err)}
	}
	var proxy *url.URL
	if d.cfg.DialRelay == nil {
		proxy, _ = relayProxy(hostport) // its error is dialRelay's
	}
	race := d.nf1Race(ctx, hostport, proxy) // QUIC where UDP passes, else TLS over TCP (nf1_quic.go)
	for {
		began := time.Now()
		nc, err := race.dial(ctx)
		if err != nil {
			return nil, unreachable(err)
		}
		if tr := httptrace.ContextClientTrace(ctx); tr != nil && tr.GotConn != nil {
			tr.GotConn(httptrace.GotConnInfo{Conn: nc}) // the relay is there, over QUIC or TCP; the address's agent has not been asked yet
		}
		dl, ok := ctx.Deadline()
		_, overQUIC := nc.(*quicConn)
		if bound := time.Now().Add(quicfirst.AgainBound); overQUIC && (!ok || bound.Before(dl)) {
			dl, ok = bound, true // a connection that lives and answers nothing: TCP is still to try
		}
		if ok {
			_ = nc.SetDeadline(dl)
		}
		var mux *dataplane.Mux
		if extra {
			mux, _, err = dataplane.UpgradeExtra(ctx, nc, addr.Relay, dataWindow)
		} else {
			mux, _, err = dataplane.Upgrade(ctx, nc, addr.Relay, "", dataWindow)
		}
		_ = nc.SetDeadline(time.Time{})
		if err == nil {
			if q, ok := nc.(*quicConn); ok {
				d.cfg.PathLog.RelayQUIC(q.q)
			} else {
				d.cfg.PathLog.RelayTCP(nc)
				d.mu.Lock()
				d.tcpMux[mux] = struct{}{}
				d.mu.Unlock()
			}
			return mux, nil
		}
		_ = nc.Close()
		nu, ok := errors.AsType[*dataplane.NoUpgradeError](err)
		switch {
		case ok && nu.Status == http.StatusUnauthorized: // a relay that serves no nf1 addresses
			return nil, &Error{Code: CodeNotFound, Message: "no nf1 service at this address (the relay serves no capability addresses)", Err: nf1.ErrNotServed}
		case ok && nu.Status == http.StatusTooManyRequests:
			return nil, &Error{Code: CodeRefused, Message: "the relay refused: too many connections from this address", Err: nf1.ErrTooMany}
		}
		if overQUIC && !ok && ctx.Err() == nil {
			if race.key != "" && errors.Is(err, os.ErrDeadlineExceeded) {
				quicfirst.Failed(race.failures, race.key, began)
			}
			// QUIC came up and ended before the relay's answer (a relay
			// that takes the connection and no data connection on it):
			// TCP is still to try
			race.quic = nil
			continue
		}
		return nil, unreachable(err)
	}
}

// handshakeError is the *Error of the rendezvous answer's or nf1.ClientTLS's
// error.
func handshakeError(ctx context.Context, err error) error {
	if e, ok := errors.AsType[*Error](err); ok { // the relay's answer, already typed
		return e
	}
	switch {
	case errors.Is(err, capaddr.ErrPin), errors.Is(err, capaddr.ErrRendezvous), errors.Is(err, capaddr.ErrTLS), errors.Is(err, nf1.ErrAnswer):
		return &Error{Code: CodeE2EEPinMismatch, Message: "the server is not this address's: " + err.Error(), Err: err}
	case errors.Is(err, nf1.ErrDirectRequired):
		return directRequired(err)
	case errors.Is(err, nf1.ErrKind):
		return &Error{Code: CodeUsage, Message: "kind_mismatch: " + err.Error(), Err: err}
	case errors.Is(err, capaddr.ErrProof):
		return &Error{Code: CodeE2EEClientRefused, Message: "the server refused this address's secret (it serves another address now, or the address was replaced)", Err: err}
	case ctx.Err() != nil:
		return &Error{Code: CodeUnreachable, Message: "no nf1 handshake within the open timeout", Err: ctx.Err()}
	}
	return &Error{Code: CodeReset, Message: "the session ended during the nf1 handshake: " + err.Error(), Err: err}
}
