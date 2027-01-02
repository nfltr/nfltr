// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/connend"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/tlsend"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// session is what a Conn carries: a link session (plain), or TLS on one
// (organisation mode, nf1: *tlsend.Conn).
type session interface {
	net.Conn
	CloseWrite() error
	Reset() error
}

// Conn is one session: a net.Conn with a half close (CloseWrite) and a
// failed end (Reset). Read returns io.EOF only at the peer's half close
// (under end-to-end TLS, after its close_notify); a session cut is an
// *Error CodeReset (Reason "drain_deadline" when a leaving relay's drain
// cut it, CodeAuth when the relay revoked the key, CodeBalanceExhausted).
// Write blocks on the session's credit and buffers nothing beyond it.
type Conn struct {
	s       session
	done    <-chan struct{}
	tc      *tlsend.Conn                        // the end-to-end TLS; nil when plain
	ds      *agent.DirectSession                // the session framed inside its TLS (an organisation session, an nf1 one with direct paths); nil: not framed
	peerEnd bool                                // Close waits for the far end's own acknowledgement, sealed by the session's channels (a framed session)
	framed  atomic.Pointer[agent.DirectSession] // ds, for the admission's watch (cutSession)
	cut     atomic.Bool                         // the admission ended: the session is reset (cutSession)
	refused atomic.Pointer[string]
	pass    func() string // an organisation session to a machine: what its passes say of a refusal or an end (orgid PassWord); nil: none
	onPass  bool          // it presents access that a member passed on
	target  Target
	id      string
	trace   string
	events  func(Event)
	life    context.Context    // a dialled session's Dialer's life: its end (Close) ends the path events (onPath); nil: none
	answer  chan error         // Early: the open's outcome; nil: answered before Dial returned
	e2ee    bool               // an accepted session the agent ended end-to-end TLS for
	caller  *Caller            // an accepted session's caller, as the relay named it
	remote  string             // an accepted session's RemoteAddr: the caller's machine
	closers []func(clean bool) // what ends with the Conn (clean: at its Close): an nf1 session's data connection, a one-shot Dialer

	anon     bool         // a dial's address is served with no account
	message  bool         // a small message (DialOptions.Message; an accepted one's ListenOptions.Parked): bounded each way
	onTCP    atomic.Bool  // a dialled nf1 session's data connection rides TCP (OnTCPLeg)
	readMu   sync.Mutex   // a link session reads one at a time: net.Conn's concurrent Reads take turns
	calls    sync.RWMutex // held shared by each Read and Write until counted: the close event waits for them
	in, out  atomic.Int64
	failure  atomic.Pointer[Error]
	endMu    sync.Mutex
	ended    chan struct{} // made by the first Close or Reset, closed once it ended what the Conn owns
	answerMu sync.Mutex
	answered error
	answerOK bool
}

func (d *Dialer) newConn(t Target, trace string) *Conn {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return &Conn{target: t, id: "s-" + hex.EncodeToString(b[:]), trace: trace, events: d.cfg.Events, life: d.life}
}

// answerEarly waits for ls's answer in the background, for Answered: until
// it comes or the session ends (Close ends it), not bounded by the dial's
// ctx, which bounds only Dial; a refusal closes ls.
func (c *Conn) answerEarly(ctx context.Context, ls *dataplane.Session) {
	c.answer = make(chan error, 1)
	ctx = context.WithoutCancel(ctx)
	go func() { c.answer <- answered(ctx, ls) }()
}

// Answered is an Early dial's outcome: nil once the agent accepted, else
// the refusal Dial would have returned (the session is closed then); ctx
// bounds the wait. A dial without Early has its answer: nil at once.
func (c *Conn) Answered(ctx context.Context) error {
	if c.answer == nil {
		return nil
	}
	c.answerMu.Lock()
	defer c.answerMu.Unlock()
	if !c.answerOK {
		select {
		case c.answered = <-c.answer:
			c.answerOK = true
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return c.answered
}

// Read reads the peer's bytes: io.EOF at its half close, a typed *Error at
// a cut or refusal, os.ErrDeadlineExceeded past a read deadline.
func (c *Conn) Read(p []byte) (int, error) {
	c.calls.RLock()
	c.readMu.Lock()
	n, err := c.s.Read(p)
	if n == 0 && err == io.EOF {
		// ponytail: link v0.12.11's Session.Read can return io.EOF on a live
		// session when a SetReadDeadline clears a passed deadline as that
		// deadline wakes the Read; a second Read tells (a real end is EOF
		// again at once). Drop once link's Read reports the wakeup itself.
		n, err = c.s.Read(p)
	}
	c.readMu.Unlock()
	in := c.in.Add(int64(n))
	c.calls.RUnlock()
	if c.message && in > nf1.MaxMessage {
		_ = c.Reset()
		return 0, &Error{Code: CodeRefused, Message: "the peer wrote more than a small message holds", Err: errMessage}
	}
	if err != nil {
		err = c.early(err)
	}
	if err != nil && err != io.EOF {
		err = c.fail(err)
	}
	return n, err
}

// early is an Early session's refusal when it ended unanswered (no byte
// comes before the accept, so the answer is in by the end), else err.
func (c *Conn) early(err error) error {
	if c.answer != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		if aerr := c.Answered(context.Background()); aerr != nil {
			return aerr
		}
	}
	return err
}

// Write sends p, blocking on the session's credit.
func (c *Conn) Write(p []byte) (int, error) {
	if c.message && c.out.Load()+int64(len(p)) > nf1.MaxMessage {
		return 0, &Error{Code: CodeUsage, Message: fmt.Sprintf("a small message holds %d bytes", nf1.MaxMessage), Err: errMessage}
	}
	c.calls.RLock()
	n, err := c.s.Write(p)
	c.out.Add(int64(n))
	c.calls.RUnlock()
	if err != nil {
		err = c.fail(c.early(err))
	}
	return n, err
}

// errMessage: more than nf1.MaxMessage one way on a small message.
var errMessage = errors.New("over a small message's size")

// Message is whether the session is a small message (DialOptions.Message, or
// one that a ListenOptions.Parked listener accepted): it stays on the relay and
// holds at most nf1.MaxMessage bytes each way.
func (c *Conn) Message() bool { return c.message }

// CloseWrite is our half close: the peer reads EOF after our bytes, its
// own still arrive (link END; under TLS close_notify first).
func (c *Conn) CloseWrite() error { return c.s.CloseWrite() }

// Close ends both directions cleanly (under TLS close_notify first) and
// what the Conn owns. A framed session's (an organisation session, an nf1
// one with direct paths: EndConfirmedByPeer) returns once the peer
// acknowledged every byte and the end, on whichever path; any other once
// the relay read them (link Sync: it then delivers them, link
// spec/RelayedClose.tla), an accepted Conn's too: a program that exits
// after a nil Close lost nothing to its own exit; an error says they may
// not have arrived, or only that their acknowledgement did not (the far
// side may have everything: no protocol tells the two apart). A framed
// session cut before it because its access was revoked or reached its end
// says that: an *Error, as a Read or Write would. A nil that
// is not EndConfirmedByPeer rests on the relay's word: a relay that drops
// the bytes can acknowledge them all the same.
//
// A Close reads no more, so while it waits for the peer to take its end
// it takes the peer's: an end with no byte unread before it is read, and
// so acknowledged, as the program's own Read of it would be. Two ends
// that closed at the same time each waited for the other's program to
// read an end neither read again, until the acknowledgement's idle bound
// (30 s) reset the session (TestNF1ClosesThatCrossBothReturn). A byte
// that is unread stays so, for a Read that runs on beside the Close
// (TestCloseLeavesThePeersBytes): the peer's wait then ends as before, at
// this side's whole close, as a reset.
func (c *Conn) Close() error {
	var err error
	if s, ok := c.s.(interface{ CloseWriteSync() error }); ok { // relayed: a link session, or TLS on one
		took := make(chan struct{})
		go func() {
			defer close(took)
			c.takeEnd()
		}()
		err = s.CloseWriteSync()
		defer func() { <-took }() // its Read returns at the session's close below
	}
	if e := c.s.Close(); err == nil {
		err = e
	}
	if err != nil && c.ds != nil && accessOver(c.ds.Err()) { // cut before this Close, and told why: no end to acknowledge
		err = c.fail(err)
	}
	c.end(true)
	return err
}

// EndConfirmedByPeer reports whether a nil Close is the far end's own
// word that it holds every byte and the end: true for a dialled session
// framed inside its TLS, whose acknowledgements are sealed between the
// two ends on every path: every organisation session, and an nf1 session
// with direct paths (relay spec/ConfirmedEnd.tla). On any other session
// (plain, or an nf1 one without direct paths) a relayed Close returns at
// the relay's acknowledgement, which the relay writes itself: nil then
// says the bytes were sent, not that the far end has them, and only an
// answer inside the session (an exit status, a receipt of the
// application's own) confirms them.
func (c *Conn) EndConfirmedByPeer() bool { return c.peerEnd }

// takeEnd takes the peer's end for a Close under way, and none of its
// data. A Read of the program's that still runs takes the end itself
// (TryLock: a wait for the mutex would also hold a bubble's clock).
func (c *Conn) takeEnd() {
	if !c.readMu.TryLock() {
		return
	}
	defer c.readMu.Unlock()
	if s, ok := c.s.(interface{ TakeEnd() }); ok { // TLS
		s.TakeEnd()
		return
	}
	_, _ = c.s.Read(nil) // a link session's: waits for data or the end, and takes only the end
}

// Reset ends the session as failed: the peer reads a reset, never a clean
// end (no close_notify under TLS).
func (c *Conn) Reset() error {
	err := c.s.Reset()
	c.end(false)
	return err
}

// end ends what the Conn owns, once; a later call waits for the first. Its
// wait is on a channel, not a sync.Once: a drain is timed, and a bubble's
// clock stands still while a goroutine waits for a mutex.
func (c *Conn) end(clean bool) {
	c.endMu.Lock()
	if ended := c.ended; ended != nil {
		c.endMu.Unlock()
		<-ended
		return
	}
	c.ended = make(chan struct{})
	c.endMu.Unlock()
	defer close(c.ended)
	for _, f := range c.closers {
		f(clean)
	}
	// A Read or Write in flight returns now that the session ended, and
	// its bytes may have moved: counted before the event
	// (TestCloseEventCountsInFlightCalls).
	c.calls.Lock()
	c.calls.Unlock() //nolint:staticcheck // a barrier: no section
	c.emit(Event{Kind: "close", BytesIn: c.in.Load(), BytesOut: c.out.Load(), Err: c.failure.Load()})
}

// Done is closed once the session has ended: the peer ended it whole, or
// both sides half-closed; an accepted Conn's at its Close or Reset.
func (c *Conn) Done() <-chan struct{} { return c.done }

// accessOver: err is a session's end by its access's, revoked or ended.
func accessOver(err error) bool {
	a, ok := errors.AsType[*link.Abort](err)
	if !ok {
		return false
	}
	reason, _ := dataplane.AbortReason(a)
	return reason == relayv1.ErrorReason_ERROR_REASON_ACCESS_REVOKED || reason == relayv1.ErrorReason_ERROR_REASON_ACCESS_ENDED
}

// SetDeadline, SetReadDeadline and SetWriteDeadline are the session's: a
// read or write past one fails with os.ErrDeadlineExceeded.
func (c *Conn) SetDeadline(t time.Time) error      { return c.s.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.s.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.s.SetWriteDeadline(t) }

// Addr is a session end's address: the target as dialled. Flow names one
// flow of a PacketListener (0: none).
type Addr struct {
	Target string
	Flow   uint64
}

func (Addr) Network() string { return "nfltr" }
func (a Addr) String() string {
	if a.Flow == 0 {
		return a.Target
	}
	return a.Target + "#" + strconv.FormatUint(a.Flow, 10)
}

// LocalAddr is this end's (the session id); RemoteAddr the target dialled,
// or for an accepted Conn the caller's machine (its name; "" when the
// relay named none).
func (c *Conn) LocalAddr() net.Addr { return Addr{Target: c.id} }
func (c *Conn) RemoteAddr() net.Addr {
	if c.caller != nil {
		return Addr{Target: c.remote}
	}
	return Addr{Target: c.target.String()}
}

// Info describes a session.
type Info struct {
	Target   string // redacted for nf1: "nf1:<rid prefix>@<relay>"
	Session  string // "s-7f3a91c2", the events' id
	Trace    string // the relays' trace id
	E2EE     bool
	Instance string // the machine the server's certificate names (a group dial: the relay's pick)
	Machine  string // the machine id that certificate carries (orgid.MachineID; "" none): unlike its name, never another machine's later
	Path     string // "relayed" | "punched" | "direct"
	// NoAccount: a dial's address is served with no account, so the session is
	// a direct one or a small message (DialOptions.Message).
	NoAccount bool
	Caller    *Caller // an accepted session's caller, as the relay authenticated it; nil for a dial
}

// Info is the session's description now (Path follows its moves, an
// accepted session's too).
func (c *Conn) Info() Info {
	i := Info{Target: c.target.String(), Session: c.id, Trace: c.trace, E2EE: c.tc != nil || c.e2ee, Path: agent.PathRelayed, NoAccount: c.anon, Caller: c.caller}
	if c.tc != nil && c.target.Kind != AddressTarget {
		if certs := c.tc.ConnectionState().PeerCertificates; len(certs) > 0 {
			i.Instance, i.Machine = certs[0].Subject.CommonName, orgid.MachineID(certs[0])
		}
	}
	if c.ds != nil {
		i.Path = c.ds.Path()
	}
	if q, ok := c.s.(*agent.QueueConn); ok { // accepted
		i.Path = q.Path()
	}
	return i
}

// Datagrams is the session's datagrams beside its stream, which go on a direct
// path only and are lost rather than late; nil: the session has none (it is
// not framed for a direct path). One of its two ends' callers asks for it once,
// an accepted Conn's after its first Read. A datagram service's flows are
// DialDatagram's.
func (c *Conn) Datagrams() *agent.SessionDatagrams {
	if c.ds != nil {
		return c.ds.SessionDatagrams()
	}
	if q, ok := c.s.(*agent.QueueConn); ok { // accepted
		return q.SessionDatagrams()
	}
	return nil
}

// Event is one of a session's events, as nfltr cat pipe prints them: open,
// path (a move: Path, and Err's Reason why when relayed), close (the byte
// counts; Err the session's failure, nil for a clean end), error (a dial
// that failed). A Listener's own are of Kind agent, their Reason connected and
// reconnecting, one pair for each connection to its relay (a move holds two for
// a moment), and redial: Err says why an attempt failed that is made again.
type Event struct {
	Kind              string
	Time              time.Time
	Target, Session   string
	E2EE              bool
	Instance, Path    string
	Reason            string         // a path event's: why it is relayed ("" when direct)
	Peer              netip.AddrPort // a direct or punched path event's: the peer's address (zero when relayed)
	NAT               string         // a path event's: the pair's NAT kinds at its last punch (agent.PathEvent.NAT; "" none)
	Attempts          int            // a path event's: the punch round's attempts behind it (0: none)
	BytesIn, BytesOut int64
	Err               *Error
}

func (c *Conn) emit(e Event) {
	if c.events == nil {
		return
	}
	i := c.Info()
	e.Time, e.Target, e.Session, e.E2EE, e.Instance = time.Now(), i.Target, i.Session, i.E2EE, i.Instance
	if e.Path == "" {
		e.Path = i.Path
	}
	c.events(e)
}

// onPath reports a direct path's move as a path event, until the
// session's Dialer closes: what Close itself cuts (the relay connection
// under a control exchange, a punch) is the Dialer's end, not a change of
// the session's path, and a session may outlive it.
func (c *Conn) onPath(p agent.PathEvent) {
	if c.life != nil && c.life.Err() != nil {
		return
	}
	c.emit(Event{Kind: "path", Path: p.Path, Reason: p.Reason, Peer: p.Peer, NAT: p.NAT, Attempts: p.Attempts})
}

// fail types a read's or write's error: a deadline and our own Close come
// back unchanged, the rest is the session's failure (the first is kept
// for the close event).
func (c *Conn) fail(err error) error {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, net.ErrClosed) {
		return err
	}
	if c.ds != nil && c.ds.Err() != nil { // this end ended it: the address's rule (no direct path any more), or its stream's own end and why
		err = c.ds.Err()
	}
	e := c.passWord(resetError(clientRefused(err)))
	c.failure.CompareAndSwap(nil, e)
	return e
}

// ReasonDrainDeadline is the Reason of a CodeReset whose session a leaving
// relay cut at its drain's deadline (link.CodeDrainDeadline): a new
// session opens on another connection.
const ReasonDrainDeadline = "drain_deadline"

// ReasonSessionForgotten is the Reason of a CodeReset whose serving machine
// said that it no longer holds the session (agent.ErrSessionForgotten): a
// new session opens as soon as the machine serves again.
const ReasonSessionForgotten = "session_forgotten"

// ReasonHolderGone is the Reason of a CodeReset whose relay said that the
// process serving the session is gone (agent.ErrHolderGone): the relay's
// word, where ReasonSessionForgotten is the machine's. A new session opens
// as soon as the machine serves again.
const ReasonHolderGone = "holder_gone"

// resetError types a session's cut: CodeReset, with its reason when a
// leaving relay's drain deadline cut it; CodeAuth when the relay revoked
// the session's key, CodeBalanceExhausted when the account's balance ran
// out; CodeReset with its reason when the serving organisation revoked the
// access or the access reached its own end, or its machine could not reach
// what the service forwards to.
func resetError(err error) *Error {
	if e, ok := errors.AsType[*Error](err); ok {
		return e // typed already (clientRefused)
	}
	if errors.Is(err, nf1.ErrDirectRequired) { // this end's own give-up (agent.DirectSession.Err)
		return directRequired(err)
	}
	if errors.Is(err, agent.ErrSessionForgotten) {
		return &Error{Code: CodeReset, Reason: ReasonSessionForgotten, Err: err,
			Message: "session ended: the machine serving it no longer holds it (its nfltr restarted, or the session was without a path for too long): open it again"}
	}
	if errors.Is(err, agent.ErrHolderGone) {
		return &Error{Code: CodeReset, Reason: ReasonHolderGone, Err: err,
			Message: "session ended: its path was lost, and the relay says that the process serving it is gone (the machine's nfltr stopped or restarted): open it again"}
	}
	if a, ok := errors.AsType[*link.Abort](err); ok {
		if a.Code == link.CodeDrainDeadline {
			return &Error{Code: CodeReset, Reason: ReasonDrainDeadline, Err: err,
				Message: fmt.Sprintf("session cut at a leaving relay's drain deadline (hop %d): open a new session", a.Hops)}
		}
		switch reason, _ := dataplane.AbortReason(a); reason {
		case relayv1.ErrorReason_ERROR_REASON_UNAUTHENTICATED:
			return &Error{Code: CodeAuth, Reason: reason.String(), Message: "session cut by the relay: " + a.Msg, Err: err}
		case relayv1.ErrorReason_ERROR_REASON_BALANCE_EXHAUSTED:
			return &Error{Code: CodeBalanceExhausted, Reason: reason.String(), Message: "session cut by the relay: " + connend.BalanceExhaustedHint, Err: err}
		case relayv1.ErrorReason_ERROR_REASON_ACCOUNT_REQUIRED:
			return directRequired(err)
		case relayv1.ErrorReason_ERROR_REASON_ACCESS_REVOKED:
			return &Error{Code: CodeReset, Reason: reason.String(), Message: "session ended: the organisation serving it revoked this access", Err: err}
		case relayv1.ErrorReason_ERROR_REASON_ACCESS_ENDED:
			return &Error{Code: CodeReset, Reason: reason.String(), Message: "session ended: the access it was opened on reached its end", Err: err}
		case relayv1.ErrorReason_ERROR_REASON_TARGET_REFUSED, relayv1.ErrorReason_ERROR_REASON_TARGET_UNREACHABLE:
			msg := "session ended: the service is served, but its machine cannot reach the program behind it"
			if a.Msg != "" {
				msg += " (" + a.Msg + ")"
			}
			return &Error{Code: CodeReset, Reason: reason.String(), Message: msg + ": start that program, or serve the address it listens on", Err: err}
		}
	}
	return &Error{Code: CodeReset, Message: "session reset: " + err.Error(), Err: err}
}

// clientRefused is the *Error of a service's refusal of this machine's
// certificate (the bad_certificate alert of its check, or
// certificate_required without one): TLS 1.3 completes the handshake here
// first, so it arrives on the first read. Other errors unchanged.
func clientRefused(err error) error {
	op, ok := errors.AsType[*net.OpError](err)
	if !ok || op.Op != "remote error" {
		return err
	}
	if msg := op.Err.Error(); msg != "tls: bad certificate" && msg != "tls: certificate required" {
		return err
	}
	return &Error{Code: CodeE2EEClientRefused, Message: "the service refused this machine's organisation certificate (the organisation's access rules do not let it use the service, or it is revoked or expired, or the service's machine could not write the session's access record: its log names which): " + err.Error(), Err: err}
}

// handshake runs the end-to-end TLS handshake: a failure is
// CodeE2EEPinMismatch (a certificate that is not the one the target names,
// or no TLS from the far side: a relay that stripped it), naming the
// refused machine for a group dial's next pick; within ctx, else
// CodeUnreachable. A grant that ended since the dial looked for it is
// CodeNotFound, as one that ended before.
func (c *Conn) handshake(ctx context.Context) error {
	err := c.tc.HandshakeContext(ctx)
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		return &Error{Code: CodeUnreachable, Message: "no answer within the open timeout (trace " + c.trace + ")", Err: ctx.Err()}
	case errors.Is(err, orgid.ErrNoGrant):
		return &Error{Code: CodeNotFound, Message: err.Error(), Err: err}
	}
	if op, ok := errors.AsType[*net.OpError](err); ok && c.onPass && op.Op == "remote error" && op.Err.Error() == noProtocol {
		if c.target.Org != "" {
			return &Error{Code: CodeE2EEClientRefused, OnPass: true, Message: fmt.Sprintf("%s does not take access passed on to another organisation: it does not serve %s, or its nfltr is from before v2.1.148. Ask whoever gave you the pass to have it updated there (nfltr update), or ask for a grant, which it takes: nfltr access request --org %s %s/%s", c.target.Where, c.target.Service, c.target.Org, c.target.Where, c.target.Service), Err: err}
		}
		return &Error{Code: CodeE2EEClientRefused, OnPass: true, Message: fmt.Sprintf("%s does not take access that a colleague passed on: it does not serve %s, or its nfltr is from before v2.1.147. Its owner updates it with: nfltr update", orgMachine(c.target), c.target.Service), Err: err}
	}
	return &Error{Code: CodeE2EEPinMismatch, Message: "end-to-end TLS with the agent failed: " + err.Error(), Err: err, peer: c.refusedPeer()}
}

// noProtocol is crypto/tls's words for the alert no_application_protocol:
// the server serves none of the names offered.
const noProtocol = "tls: no application protocol"

// passWord is e, a refusal or an end of an organisation session, with what
// this machine's passes for the service say of it.
func (c *Conn) passWord(e *Error) *Error {
	over := e.Code == CodeE2EEClientRefused || c.onPass && e.Code == CodeReset &&
		(e.Reason == relayv1.ErrorReason_ERROR_REASON_ACCESS_REVOKED.String() || e.Reason == relayv1.ErrorReason_ERROR_REASON_ACCESS_ENDED.String())
	if !over || c.pass == nil {
		return e
	}
	word := c.pass()
	if word == "" {
		return e
	}
	told := *e
	told.Message, told.OnPass = word+" ("+e.Message+")", true
	return &told
}

func (c *Conn) refusedPeer() string {
	if p := c.refused.Load(); p != nil {
		return *p
	}
	return ""
}

// recordRefused makes cfg record the machine whose certificate its check
// refused (a group dial excludes it from the next pick), only for a
// session keep takes (nil: all).
func (c *Conn) recordRefused(cfg *tls.Config, keep func(tls.ConnectionState) bool) {
	verify := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		err := verify(cs)
		if err != nil && len(cs.PeerCertificates) > 0 && (keep == nil || keep(cs)) {
			c.refused.Store(&cs.PeerCertificates[0].Subject.CommonName)
		}
		return err
	}
}

// asError is err as an *Error (a typed one, else CodeOf's class).
func asError(err error) *Error {
	if e, ok := errors.AsType[*Error](err); ok {
		return e
	}
	return &Error{Code: CodeOf(err), Message: err.Error(), Err: err}
}

// directRequired is the *Error of a session to or of an address served
// with no account that found no direct path or lost it: the relay's cut
// (ERROR_REASON_ACCOUNT_REQUIRED) or this end's give-up
// (nf1.ErrDirectRequired), the same at both ends.
func directRequired(err error) *Error {
	if !errors.Is(err, nf1.ErrDirectRequired) {
		err = fmt.Errorf("%w: %w", nf1.ErrDirectRequired, err)
	}
	return &Error{Code: CodeDirectRequired, Reason: relayv1.ErrorReason_ERROR_REASON_ACCOUNT_REQUIRED.String(), Message: err.Error(), Err: err}
}
