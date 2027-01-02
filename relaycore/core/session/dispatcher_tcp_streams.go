// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

// Per-agent stream registry and per-session state of the TCP dispatcher
// (dispatcher_tcp.go): an agent's ConnectTCP streams, the auxiliary
// connections a busy agent binds to its primary stream, and the sessions
// spread over them.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/link"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/directory"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/internal/bytequeue"
	"github.com/nfltr/nfltr/relaycore/platform/metrics"
	"github.com/spf13/viper"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// tcpAgentStreamsHeader is the ConnectTCP response header that asks the
// agent to open that many streams in all (the agent SDK's tcpStreamsHeader).
// New sessions are spread over an agent's streams: each stream has one
// sender and grpc-go's 64 KiB write quota, so with one stream concurrent
// sessions queue behind each other. Plain metadata, no message change:
// older agents ignore it, older relays never send it.
const tcpAgentStreamsHeader = "x-nfltr-tcp-streams"

// tcpAgentStreams is how many streams the relay asks each agent for; 4
// measured +7-8% at 8 sessions over 1 (relay at one CPU).
const tcpAgentStreams = 4

// TCPBindHeader carries the token that binds an auxiliary connection to an
// agent's primary stream (x-nfltr-tcp-bind). The relay sends a
// random token in a stream's response header; an agent that knows the
// header opens its further streams each on a connection of its own and
// presents the token in the ConnectTCP request metadata; the relay echoes
// it in the response header once the stream is bound. Every HTTP/2
// connection has one writer and one reader goroutine at each end, so
// streams on separate connections stop sharing them.
const TCPBindHeader = "x-nfltr-tcp-bind"

// tcpAuxIdle is how long an auxiliary stream may carry no session before
// the relay retires it (TCPDispatcher.auxIdle): it takes no new sessions,
// and once its last one ends the stream ends and the agent closes the
// connection. An idle agent is left with its primary connection.
const tcpAuxIdle = 30 * time.Second

// ---------------------------------------------------------------------------
// tcpAgentStream -- per-agent stream state
// ---------------------------------------------------------------------------

type tcpAgentStream struct {
	// SendCh is the agent outbox: frames the server sends to the agent on
	// a gRPC stream (a data connection is written inline: enqueue).
	SendCh chan *pb.TCPData

	// Done is closed when the agent stream ends (RegisterStream returns).
	Done chan struct{}

	// agent is the agent whose stream this is; session names a primary
	// stream in the agent's inventory record (renewals).
	agent   string
	session directory.Session
	// token binds auxiliary connections to this stream (tcpBindHeader);
	// aux counts them (under TCPDispatcher.mu). Empty on an auxiliary stream.
	token string
	aux   int
	// primary is the stream an auxiliary stream is bound to; it ends with
	// it. drained is closed once a retired auxiliary stream has no session.
	primary *tcpAgentStream
	drained chan struct{}
	// link is a primary's agent link (agent_link.go; under agentLink.mu).
	link linkUse
	// held is a primary's gRPC context, held under its credential
	// (grpcauth.AuthStreamInterceptor): a revocation or expiry ends it
	// with identity.Ended's cause (credentialEnded).
	held context.Context
	// silent is closed once a primary's agent link went silent past its
	// liveness timeout (agentLink.silent): the stream ends. nil on an
	// auxiliary stream.
	silent     chan struct{}
	silentOnce sync.Once
	// cr is the stream's per-session credit (grpcCredit).
	cr *link.Credit
	// tr is the stream's trace (-tags relaytrace, trace_on.go); no room
	// without.
	tr traceStream

	Mu       sync.Mutex
	Sessions map[string]*tcpSession
	ending   bool // takes no new session: retired or ended
	opened   int  // sessions added so far, for the idle check
	idleMark int  // opened at the previous idle check

	// ackWaits counts the sessions whose ends wait for the agent's ack
	// (awaitAck), at most ackWaitCap: a connected agent that acks no
	// end pins none past endAckIdle (spec/AgentLink.tla GiveUp, AckCap).
	ackWaits   atomic.Int64
	ackWaitCap int64

	// shares are the shares whose policy the agent enforces on E2EE
	// sessions (tcpSharePolicyHeader), set at registration of a primary
	// stream. An auxiliary stream carries none of its own: it enforces
	// what its primary declared (enforcesShare).
	shares []string
	// nf1 are the capability addresses' rids the stream's connection
	// declared with their proofs (declaredNF1), each with its target, set
	// at registration of a primary stream; an auxiliary stream has its
	// primary's (declaresNF1).
	nf1 map[[agentservices.RIDSize]byte]string
	// instance is the agent process whose primary this is (instances.go);
	// zero: it named none.
	instance dataplane.Instance
	// drains: the process only finishes its sessions (registerPrimary);
	// instanceAt is when its replica's record was last written (sendLoop).
	drains     bool
	instanceAt time.Time
	// keep is how long the sessions open on a primary run on once another
	// process took its agent over (keepReplaced).
	keep time.Duration
	// moves: the agent moves off a leaving replica (agent_move.go).
	moves bool
	// movingAway: a rebalancing move of the agent (agent_rebalance.go) is
	// under way or done; once its new session takes the record, this stream
	// stays until the agent closes it with its sessions, as in a drain.
	movingAway atomic.Bool
	// http is what the agent announced of HTTP sessions on a primary
	// stream (dataplane.HTTPSessionsHeader): "" none, "1" beside raw TCP,
	// "only" (agent.HTTPSessionsOnly) without (agent_http_link.go).
	http string
	// route names a primary stream on this relay, no other's
	// (HTTPRoute: the HTTP pool's key).
	route uint64
}

// NewTCPAgentStream returns an agent's TCP stream with no sessions. Its
// per-session credit is the relay's 8 MiB window each way until
// RegisterStream or RegisterAuxStream takes the window the agent asked
// for (dataplane.CreditHeader).
func NewTCPAgentStream() *tcpAgentStream {
	a := &tcpAgentStream{
		SendCh:   make(chan *pb.TCPData, 64),
		Done:     make(chan struct{}),
		Sessions: make(map[string]*tcpSession),

		ackWaitCap: maxAckWaits,
	}
	a.cr = link.NewCredit(tcpGRPCWindow, tcpGRPCWindow, func(sid string, n int) { a.enqueue(dataplane.WindowFrame(sid, n)) })
	return a
}

// send queues a frame into the agent outbox, blocking until space is
// available or the agent stream ends. This provides backpressure to
// callers instead of silently dropping data. sendCh is never closed: a
// session may still be sending when the stream ends.
func (a *tcpAgentStream) send(f *pb.TCPData) {
	if isSessionData(f) {
		a.sendData(f)
		return
	}
	a.enqueue(f)
}

func (a *tcpAgentStream) enqueue(f *pb.TCPData) { a.enqueueUnless(f, nil) }

// enqueueUnless is enqueue that gives up once stop is closed (an
// in-process session's end: spec/README.md finding 3); it reports false
// then, the frame not sent.
func (a *tcpAgentStream) enqueueUnless(f *pb.TCPData, stop <-chan struct{}) bool {
	if traceOn && traced(a) {
		return traceEnqueue(a, f, stop)
	}
	select {
	case a.SendCh <- f:
		metrics.AddTransferBytes(metrics.PathTCPGRPC, len(f.GetData()), 0)
	case <-a.Done:
	case <-stop:
		return false
	}
	return true
}

// addSession adds a session unless the stream takes no more (retired or
// ended); the caller then picks another stream (TCPDispatcher.attach).
func (a *tcpAgentStream) addSession(id string, s *tcpSession) bool {
	if traceOn {
		return traceTCPStep(a, "PlaceTCP", id, func() bool { return a.addSessionNow(id, s) })
	}
	return a.addSessionNow(id, s)
}

func (a *tcpAgentStream) addSessionNow(id string, s *tcpSession) bool {
	a.Mu.Lock()
	defer a.Mu.Unlock()
	if a.ending {
		return false
	}
	a.Sessions[id] = s
	a.opened++
	return true
}

func (a *tcpAgentStream) removeSession(id string) {
	if traceOn && traced(a) {
		traceFinish(a, id, func() { a.removeSessionNow(id) })
		return
	}
	a.removeSessionNow(id)
}

func (a *tcpAgentStream) removeSessionNow(id string) {
	a.Mu.Lock()
	delete(a.Sessions, id)
	a.drainedLocked()
	a.Mu.Unlock()
	a.cr.Forget(id)
}

// retire stops the stream taking sessions; drained closes once the last
// one ends.
func (a *tcpAgentStream) retire() {
	a.Mu.Lock()
	a.ending = true
	a.drainedLocked()
	a.Mu.Unlock()
}

func (a *tcpAgentStream) drainedLocked() {
	if a.ending && len(a.Sessions) == 0 && a.drained != nil {
		select {
		case <-a.drained:
		default:
			close(a.drained)
		}
	}
}

// idle reports whether the stream carried no session since the previous
// call.
func (a *tcpAgentStream) idle() bool {
	a.Mu.Lock()
	defer a.Mu.Unlock()
	idle := len(a.Sessions) == 0 && a.opened == a.idleMark
	a.idleMark = a.opened
	return idle
}

// Dispatch routes a frame received from the agent to its session. It never
// waits: the agent sends a session no more than its credit, which its queue
// holds (openCredit).
func (a *tcpAgentStream) Dispatch(frame *pb.TCPData) {
	id := frame.GetSessionId()
	a.Mu.Lock()
	sess := a.Sessions[id]
	a.Mu.Unlock()
	if sess == nil {
		return
	}
	if frame.GetClose() {
		if frame.GetHalf() {
			// Its queue took every byte before (FIFO). Acked once: a
			// repeat started another goroutine waiting for an outbox the
			// agent may never drain (TestTCPTunnelEndAckRepeatedHalfCloseAcksOnce).
			if !sess.isClosed() && !sess.peerHalf.Load() {
				go a.enqueue(dataplane.EndAckFrame(id)) // a receive loop never waits for its outbox
			}
			if !a.peerClosedWrite(sess) {
				a.startAckWait(id, sess)
				return // the client's bytes still go to the agent, or its half close waits for its ack
			}
		} else if !sess.peerHalf.Load() {
			// Only the abort flag makes a whole close an abort; without it
			// the agent's end is clean, with or without its half close
			// before (spec/AgentLink.tla CleanEnd).
			if frame.GetAbort() {
				if r := frame.GetAbortReason(); r > 0 {
					sess.cause.Store(&link.Abort{Code: dataplane.AbortCode(relayv1.ErrorReason(r)), Msg: "ended by the agent"})
				}
				sess.aborted.Store(true) // before the queue closes: its reader sees it
			} else {
				sess.wholeEnd.Store(true) // the reader gets the queued tail, then EOF
			}
		}
		sess.markClosed() // its queued tail is still delivered
		return
	}
	if data := frame.GetData(); len(data) > 0 {
		sess.recvQ.Push(data) // never waits: within the session's credit
	}
}

// peerClosedWrite records the agent's half close (TCPData.half): the
// client reads EOF once the queued tail is delivered. It reports whether
// the client's side had ended too: both halves end the session (each side
// ends it on its own; no close follows). A
// client whose own half close was not acked yet gets neither: its EOF and
// the session's end wait for the ack (recvAck), or the stream's end
// resets it (lose; spec/README.md finding 2).
func (a *tcpAgentStream) peerClosedWrite(sess *tcpSession) bool {
	sess.endMu.Lock()
	sess.peerHalf.Store(true)
	self := sess.selfHalf.Load()
	done := !self || sess.acked
	sess.endMu.Unlock()
	if done {
		sess.recvQ.Close()
	}
	return self && done
}

// recvAck takes the agent's ack of a session's half close
// (dataplane.EndAckFrame): once the agent half-closed too the session ends
// cleanly.
func (a *tcpAgentStream) recvAck(f *pb.TCPData) {
	a.Mu.Lock()
	sess := a.Sessions[string(f.GetData())]
	a.Mu.Unlock()
	if sess == nil {
		return
	}
	sess.endMu.Lock()
	sess.acked = sess.selfHalf.Load()
	end := sess.acked && sess.peerHalf.Load()
	sess.endMu.Unlock()
	if sess.acked {
		sess.ackOnce.Do(func() { close(sess.ackCh) })
	}
	if end {
		sess.markClosed()
	}
}

// recvDone takes the agent's report that a session's half close reached
// its target (dataplane.EndDoneFrame): the in-process conn's
// CloseWriteSync returns nil.
func (a *tcpAgentStream) recvDone(f *pb.TCPData) {
	a.Mu.Lock()
	sess := a.Sessions[string(f.GetData())]
	a.Mu.Unlock()
	if sess != nil && sess.selfHalf.Load() {
		sess.doneOnce.Do(func() { close(sess.doneCh) })
	}
}

// granted counts a window update of a session (the agent's target read
// its bytes): the progress the wait for its end's report is bounded by.
func (a *tcpAgentStream) granted(f *pb.TCPData) {
	sid, _, err := dataplane.ParseWindowFrame(f)
	if err != nil {
		return
	}
	a.Mu.Lock()
	sess := a.Sessions[sid]
	a.Mu.Unlock()
	if sess != nil {
		sess.grants.Add(1)
	}
}

// sendDone reports the agent's half close of session id delivered: its
// onward app took every byte and the end (spec/AgentLink.tla TakeEnd,
// SendDone); once, on its own goroutine.
func (a *tcpAgentStream) sendDone(id string, sess *tcpSession) {
	if !sess.peerHalf.Load() || sess.doneSent.Swap(true) {
		return
	}
	if traceOn {
		traceTakeEnd(sess)
	}
	go a.enqueue(dataplane.EndDoneFrame(id)) // as the ack: no caller waits for the outbox
}

// closeWrite passes the client's half close on (TCPData.half): the
// agent's target reads EOF after the bytes sent before, and the agent's
// bytes keep coming. Once the agent half-closed too and acked it
// (recvAck), the session ends.
func (a *tcpAgentStream) closeWrite(id string, sess *tcpSession) {
	sess.wmu.Lock()
	sess.endMu.Lock()
	if sess.abortSent.Load() || sess.selfHalf.Swap(true) { // nothing after its end (abort)
		sess.endMu.Unlock()
		sess.wmu.Unlock()
		return
	}
	sess.endMu.Unlock()
	a.send(&pb.TCPData{SessionId: id, Close: true, Half: true})
	sess.halfSent.Store(true) // only now may its ack be waited for
	sess.wmu.Unlock()
	a.startAckWait(id, sess)
}

// maxAckWaits caps a stream's sessions waiting for the agent's ack of
// their ends (ackWaits); endAckIdle bounds each wait while the agent's
// target takes none of the session's bytes (no window update), as
// endDoneIdle bounds a report's.
const (
	maxAckWaits = 1024
	endAckIdle  = 30 * time.Second
)

// startAckWait starts awaitAck for a visitor's session (handleLocalConn
// waits for its end) once both halves closed and the agent has not acked
// the client's: the session ends only at the ack, the stream's end, or
// awaitAck's give-up. Once per session. An in-process conn's app bounds
// its own wait (CloseWriteSync's endDoneIdle), and once it closed the conn
// forgetOnceAcked waits in awaitAck.
func (a *tcpAgentStream) startAckWait(id string, sess *tcpSession) {
	if sess.abort == nil {
		return // an in-process conn's
	}
	if ackPending(sess) && !sess.ackWait.Swap(true) {
		go a.awaitAck(id, sess) // Dispatch never waits: the give-up sends
	}
}

// ackPending: both halves of sess closed, the client's half close is in
// the outbox, and the agent has not acked it (spec/AgentLink.tla
// AckPending). selfHalf alone is set before the frame waits for the
// outbox: an agent's half close received then started awaitAck for a
// close not sent (TestTCPTunnelEndAckWaitStartsOnceHalfCloseSent).
func ackPending(sess *tcpSession) bool {
	sess.endMu.Lock()
	defer sess.endMu.Unlock()
	return sess.halfSent.Load() && sess.peerHalf.Load() && !sess.acked
}

// awaitAck waits for the agent's ack of the session's end (recvAck), the
// stream's end (CloseAll, Done), or endAckIdle without a window update;
// then, or at once past ackWaitCap, it gives the session up (giveUp,
// spec/AgentLink.tla GiveUp, AwaitAck; mutants ack-forever, no-ack-cap).
func (a *tcpAgentStream) awaitAck(id string, sess *tcpSession) {
	defer a.ackWaits.Add(-1)
	if a.ackWaits.Add(1) > a.ackWaitCap {
		a.giveUp(id, sess)
		return
	}
	if traceOn {
		traceAwaitAck(a, id, func() bool { return ackPending(sess) })
	}
	idle := time.NewTimer(endAckIdle)
	defer idle.Stop()
	seen := sess.grants.Load()
	for {
		select {
		case <-sess.ackCh:
			return
		case <-sess.ackOver:
			return
		case <-a.Done:
			return
		case <-idle.C:
			if g := sess.grants.Load(); g != seen {
				seen = g
				idle.Reset(endAckIdle)
				continue
			}
			a.giveUp(id, sess)
			return
		}
	}
}

// giveUp ends a session whose end the agent did not ack with the relay's
// own whole close (spec/AgentLink.tla GiveUp, as Abort): its tail may not
// have reached the agent's target, so a visitor is cut (its abort, then
// TCPData.abort: the target is reset), never a clean end (mutant
// forget-at-deadline); an in-process conn its app closed is sent its
// close (once: abortSent) and forgotten (forgetOnceAcked). Nothing for a
// session that ended otherwise meanwhile.
func (a *tcpAgentStream) giveUp(id string, sess *tcpSession) {
	decide := func() bool {
		a.Mu.Lock()
		live := a.Sessions[id] == sess
		a.Mu.Unlock()
		sess.endMu.Lock()
		defer sess.endMu.Unlock()
		live = live && !sess.acked
		if live {
			sess.lost.Store(true) // before the queue closes: handleLocalConn resets, never a clean end
		}
		return live
	}
	var live bool
	if traceOn {
		live = traceGiveUp(a, id, decide)
	} else {
		live = decide()
	}
	if !live {
		return
	}
	sess.wmu.Lock()
	if sess.abort != nil {
		sess.abort()
	}
	if !sess.abortSent.Swap(true) {
		a.send(&pb.TCPData{SessionId: id, Close: true, Abort: sess.abort != nil})
	}
	sess.wmu.Unlock()
	sess.markClosed()
	sess.endAckWait()
}

// CloseAll tears down all active sessions: the stream ended under them.
// One the agent had not ended (no close, no half close of its own) is
// lost: its client is cut (abort) and its in-process reader gets
// errTCPSessionLost, never the clean end the agent's close gives, since
// the bytes it got may be short of the whole stream
// (TestTCPTunnelStreamLossCutsSessions). Senders waiting for credit
// give up.
func (a *tcpAgentStream) CloseAll() {
	a.Mu.Lock()
	defer a.Mu.Unlock()
	a.ending = true
	for _, sess := range a.Sessions {
		if sess.lose() && sess.abort != nil {
			sess.abort()
		}
		sess.endAckWait()
	}
	a.cr.Close()
}

// ---------------------------------------------------------------------------
// Registry: an agent's streams
// ---------------------------------------------------------------------------

// RegisterStream is called by the ConnectTCP gRPC handler when an agent opens
// a TCP tunnel stream (its session s, as its record names it).  It blocks
// until the stream ends.
//
// onControl, if non-nil, is called for control frames — TCPData frames whose
// session_id starts with "_".  This allows the Dispatcher to handle protocol
// extensions (e.g. certificate rotation notifications) without coupling the
// TCPDispatcher to specific features.
func (d *TCPDispatcher) RegisterStream(agentID string, stream pb.Dispatcher_ConnectTCPServer, s directory.Session, onControl func(*pb.TCPData)) error {
	return d.registerPrimary(agentID, stream, s, onControl, false)
}

// registerPrimary is RegisterStream; with drains the stream is a draining
// process's (dataplane.DrainHeader): registered for its instance alone, it
// is in no rotation, so it takes no session but one that names it, and
// neither the agent's name nor its record move to it (spec/Takeover.tla
// Redial, NameStaysWithNewest).
func (d *TCPDispatcher) registerPrimary(agentID string, stream pb.Dispatcher_ConnectTCPServer, s directory.Session, onControl func(*pb.TCPData), drains bool) error {
	as := NewTCPAgentStream()
	as.agent = agentID
	as.session = s
	as.held = stream.Context()
	resume := firstIncoming(stream.Context(), agentLinkResumeHeader)
	as.token = d.resumeToken(agentID, resume, goneFor(stream.Context()))
	as.link.counted = resume != "" && as.token == resume // its connection was counted bound
	as.shares = sharesEnforcedBy(stream.Context())
	as.nf1 = declaredNF1(stream.Context(), d.nf1Hosts)
	as.moves = advertisesMove(stream.Context())
	as.http = httpSessions(stream.Context())
	as.route = d.nextRoute.Add(1)
	as.instance, as.drains = instanceOf(stream.Context()), drains
	drainFor := dataplane.DrainFor(metadata.ValueFromIncomingContext(stream.Context(), dataplane.DrainForHeader))
	as.keep = keepReplaced(drainFor)
	var err error
	if as.cr, err = grpcCredit(stream.Context(), as.enqueue); err != nil {
		return err
	}
	if traceOn {
		traceUp(as)
	}
	as.silent = make(chan struct{})
	// Ask the agent for tcpAgentStreams streams in all, on connections
	// bound with the token; a draining one keeps its one.
	streams := tcpAgentStreams
	if drains {
		streams = 1
	}
	md := metadata.Pairs(tcpAgentStreamsHeader, strconv.Itoa(streams), TCPBindHeader, as.token,
		dataplane.CreditHeader, strconv.Itoa(tcpGRPCWindow), dataplane.EndAckHeader, "1", dataplane.EndDoneHeader, "1")
	if drainFor > 0 {
		md = metadata.Join(md, metadata.Pairs(dataplane.DrainForPairs(as.keep)...))
	}
	if d.Link != nil {
		md = metadata.Join(md, d.Link.ask(stream.Context(), as))
	}

	if drains {
		if err := d.enterInstance(as); err != nil {
			return err
		}
	} else {
		d.enterRotation(agentID, as)
	}
	d.putInstance(as)
	defer d.dropInstance(as) // after unregister: another of its connections may be here
	// The header goes out once the token binds: the agent dials at once.
	// Sessions placed here meanwhile only queue (the sender starts below).
	_ = stream.SendHeader(md)
	if d.Link != nil {
		d.Link.dialNow(as) // its liveness is the agent's (agent_link.go)
	}

	defer d.unregister(agentID, as)
	if !drains {
		metrics.AgentUp(s.Account, agentID)
		defer metrics.AgentDown(agentID)
	}
	// The receiver runs beside; the sender runs here, where it can end the
	// stream (a drain) and renew the agent's record without a goroutine
	// more per agent.
	recvDone := make(chan error, 1)
	go func() { recvDone <- d.recvLoop(as, stream, onControl) }()
	return d.sendLoop(agentID, as, stream, recvDone)
}

// enterRotation adds the primary as to the agent's rotation here, in
// session order (directory.Session.Newer; registration order on a tie): it
// takes new sessions unless a newer session's primary is here, which an
// older session's slower claim must not displace (the relay server
// spec/README.md finding R9; Replicas.tla Register and Routing,
// TestReplicasModelWalks), and wakes the opens waiting for a registration.
func (d *TCPDispatcher) enterRotation(agentID string, as *tcpAgentStream) {
	d.Mu.Lock()
	defer d.Mu.Unlock()
	if cur := d.Streams[agentID]; cur == nil || !cur.session.Newer(as.session) {
		d.Streams[agentID] = as
	}
	all := d.All[agentID]
	i := slices.IndexFunc(all, func(s *tcpAgentStream) bool { return s.primary == nil && s.session.Newer(as.session) })
	if i < 0 {
		i = len(all)
	}
	d.All[agentID] = slices.Insert(all, i, as)
	d.bound[as.token] = as
	d.addInstanceLocked(as)
	if traceOn {
		traceHRegister(d, as)
	}
	close(d.registered)
	d.registered = make(chan struct{})
}

// RegisterAuxStream serves a stream an agent opened on an auxiliary
// connection, bound with token to one of its streams (the primary). It
// carries sessions like any other stream of the agent but is not an agent
// session of its own: nothing else about the agent is registered, and it
// ends when the primary ends or after it idled 30 s. An unknown
// token, one of another agent, or one past the primary's 3
// auxiliary streams is refused.
func (d *TCPDispatcher) RegisterAuxStream(agentID, token string, stream pb.Dispatcher_ConnectTCPServer) error {
	as := NewTCPAgentStream()
	as.agent, as.drained = agentID, make(chan struct{})
	var err error
	if as.cr, err = grpcCredit(stream.Context(), as.enqueue); err != nil {
		return err
	}
	if traceOn {
		traceUp(as) // before bindAux publishes it: a session's Open is in its trace (finding 51)
	}
	if err := d.bindAux(token, as); err != nil {
		return err
	}
	// The header goes out before the sender starts: a session that picks
	// the stream meanwhile only queues its open frame.
	md := metadata.Pairs(TCPBindHeader, token,
		dataplane.CreditHeader, strconv.Itoa(tcpGRPCWindow), dataplane.EndAckHeader, "1", dataplane.EndDoneHeader, "1")
	_ = stream.SendHeader(md)
	return d.serveAux(agentID, as, stream)
}

// bindAux adds an auxiliary stream bound with token to agentID's primary
// stream to the agent's rotation; serveAux serves it.
func (d *TCPDispatcher) bindAux(token string, as *tcpAgentStream) error {
	d.Mu.Lock()
	defer d.Mu.Unlock()
	p := d.bound[token]
	if p == nil || !slices.Contains(d.All[as.agent], p) {
		return status.Error(codes.NotFound, "no tcp stream of this agent to bind to")
	}
	if p.aux >= tcpAgentStreams-1 {
		return status.Errorf(codes.ResourceExhausted, "an agent binds at most %d auxiliary tcp connections", tcpAgentStreams-1)
	}
	p.aux++
	as.primary = p // before it is published: sessions read it
	d.All[as.agent] = append(d.All[as.agent], as)
	return nil
}

// serveAux serves a bound auxiliary stream until it ends: its primary
// ended, it retired and its sessions ended, or the stream broke.
func (d *TCPDispatcher) serveAux(agentID string, as *tcpAgentStream, stream tcpFrameStream) error {
	p := as.primary
	defer d.unregister(agentID, as)
	go func() { _ = d.sendLoop(agentID, as, stream, nil) }()
	errc := make(chan error, 1)
	go func() { errc <- d.recvLoop(as, stream, nil) }()
	select {
	case err := <-errc:
		return err
	case <-as.drained: // retired and its sessions ended
		return nil
	case <-p.Done:
		return nil
	}
}

func newBindToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand.Read never fails
	return hex.EncodeToString(b)
}

// unregister removes a stream that ended; an agent stays registered until
// its last stream ends.
func (d *TCPDispatcher) unregister(agentID string, as *tcpAgentStream) {
	if traceOn {
		traceDown(as)
	}
	close(as.Done)
	d.Mu.Lock()
	d.leaveRotationLocked(agentID, as)
	d.removeInstanceLocked(as)
	if traceOn && as.primary == nil && !as.drains {
		traceHPrimEnd(as)
	}
	// It takes no session from here on, as it leaves the rotation: the
	// opens primaryEnded wakes (waiting for its agent link) pick another
	// stream or are refused offline (attach), never placed on this one to
	// be lost by CloseAll (TestOpenWokenByItsStreamsEndIsRefused).
	as.Mu.Lock()
	as.ending = true
	as.Mu.Unlock()
	if as.primary != nil {
		as.primary.aux--
	} else if d.bound[as.token] == as { // not resumed by a newer primary (resumeToken)
		delete(d.bound, as.token)
	}
	var cut []io.Closer
	if as.primary == nil && d.Link != nil {
		cut = d.Link.primaryEnded(as) // under d.Mu: a resume sees the token bound or graced
	}
	d.Mu.Unlock()
	for _, c := range cut { // after the locks: a close unbinds under the link's Mu
		_ = c.Close()
	}
	as.CloseAll()
}

// leaveRotationLocked removes as from agentID's streams; when it was the
// newest primary, the latest primary left, if any, takes its place
// (auxiliary ones end with theirs). Under d.Mu.
func (d *TCPDispatcher) leaveRotationLocked(agentID string, as *tcpAgentStream) {
	rest := slices.DeleteFunc(d.All[agentID], func(s *tcpAgentStream) bool { return s == as })
	if len(rest) == 0 {
		delete(d.All, agentID)
	} else {
		d.All[agentID] = rest
	}
	if d.Streams[agentID] == as {
		delete(d.Streams, agentID)
		for _, s := range slices.Backward(rest) {
			if s.primary == nil {
				d.Streams[agentID] = s
				break
			}
		}
	}
}

// replacedDrainMax is what a stated drain adds at most to how long a
// replica keeps a replaced primary: an agent holds no connection here past
// it by what it states.
const replacedDrainMax = 10 * time.Minute

// keepReplaced bounds how long a replica keeps a primary stream that a
// newer session of its agent on another replica superseded, for the
// sessions open on it: the time a replaced agent waits for its stop, then
// its drain (spec/ReplacedDrain.tla Keeps). One that states none closes the
// connection itself after ReplacedWait (relay client v0.19.4+).
func keepReplaced(drain time.Duration) time.Duration {
	return dataplane.ReplacedWait + min(drain, replacedDrainMax)
}

// yield takes a primary stream that a newer session of its agent (on
// another replica) superseded out of this replica's routing: new opens go
// where the directory points, the sessions open on it and its auxiliary
// streams run on. It reports whether any is open (the stream then stays
// until they end, tcpAgentStream.keep at most: sendLoop).
func (d *TCPDispatcher) yield(agentID string, as *tcpAgentStream) bool {
	d.Mu.Lock()
	d.leaveRotationLocked(agentID, as)
	d.Mu.Unlock()
	traceTCPStep(as, "TCPSupersede", "", func() bool {
		as.Mu.Lock()
		as.ending = true // a session placed meanwhile picks another stream (attach)
		as.Mu.Unlock()
		return true
	})
	return d.carries(agentID, as)
}

// carriesSessions reports whether any of agentID's primary streams here
// (older ones not yet ended too) carries a session (spec/README.md
// finding 18).
func (d *TCPDispatcher) carriesSessions(agentID string) bool {
	d.Mu.RLock()
	all := slices.Clone(d.All[agentID])
	d.Mu.RUnlock()
	c := slices.ContainsFunc(all, func(s *tcpAgentStream) bool { return s.primary == nil && d.carries(agentID, s) }) ||
		d.Link != nil && d.Link.carriesGraced(agentID)
	if traceOn {
		traceHCarries(d, agentID, c)
	}
	return c
}

// carries reports whether the primary stream as, the agent link of the
// token it holds or an auxiliary stream bound to it has a session open.
func (d *TCPDispatcher) carries(agentID string, as *tcpAgentStream) bool {
	if d.carriesLink(as) {
		return true
	}
	d.Mu.RLock()
	streams := append([]*tcpAgentStream{as}, d.All[agentID]...)
	d.Mu.RUnlock()
	for _, s := range streams {
		if primaryOf(s) != as {
			continue
		}
		s.Mu.Lock()
		n := len(s.Sessions)
		s.Mu.Unlock()
		if n > 0 {
			return true
		}
	}
	return false
}

// retire takes an idle auxiliary stream out of the agent's rotation; it
// ends once its sessions have (RegisterAuxStream).
func (d *TCPDispatcher) retire(agentID string, as *tcpAgentStream) {
	d.Mu.Lock()
	if rest := slices.DeleteFunc(d.All[agentID], func(s *tcpAgentStream) bool { return s == as }); len(rest) > 0 {
		d.All[agentID] = rest
	} else {
		delete(d.All, agentID)
	}
	d.Mu.Unlock()
	as.retire()
}

// sendLoop drains sendCh into the stream (server -> agent) and sends the
// heartbeats from the same goroutine (one per stream) until the stream ends;
// for an auxiliary stream it also retires it once idle. recvDone is set for
// a primary stream, whose sender runs on the
// handler goroutine: it returns the receiver's end, renews the agent's
// inventory record and lets the agent go during a drain (drain.go).
func (d *TCPDispatcher) sendLoop(agentID string, as *tcpAgentStream, stream tcpFrameStream, recvDone <-chan error) error {
	flush, _ := stream.(interface{ Flush() error })
	// A gRPC stream's context ends with the stream, or earlier when the
	// relay ends it (its credential revoked: revocation.go).
	var ended <-chan struct{}
	var streamCtx context.Context
	if c, ok := stream.(interface{ Context() context.Context }); ok {
		streamCtx = c.Context()
		ended = streamCtx.Done()
	}
	var tick, idle, renew, record, leave, replaced, replacedBound <-chan time.Time
	var leaving, renewNow <-chan struct{}
	if d.heartbeatInterval > 0 { // the agent link pings itself (LinkUp)
		ticker := time.NewTicker(d.heartbeatInterval)
		defer ticker.Stop()
		tick = ticker.C
	}
	if as.primary != nil {
		ticker := time.NewTicker(d.AuxIdle)
		defer ticker.Stop()
		idle = ticker.C
	}
	if recvDone != nil {
		if d.renewEvery > 0 && d.renew != nil && !as.drains {
			ticker := time.NewTicker(d.renewEvery)
			defer ticker.Stop()
			renew = ticker.C
			if d.renewNow != nil {
				renewNow = d.renewNow()
			}
		}
		if d.instanceIndex() != nil && !as.instance.IsZero() {
			// also of a stream that renews no agent's record any more: a
			// replaced or draining process's sessions re-attach through it
			ticker := time.NewTicker(instanceCheck)
			defer ticker.Stop()
			record = ticker.C
		}
		leaving = d.leavingFor(agentID)
	}
	for {
		var frame *pb.TCPData
		select {
		case frame = <-as.SendCh:
		case <-tick:
			if d.LinkUp(agentID) {
				continue // the agent link's liveness stands for the agent's
			}
			frame = &pb.TCPData{SessionId: tcpHeartbeatControlSessionID}
		case <-idle:
			if as.idle() {
				d.retire(agentID, as)
				idle = nil
			}
			continue
		case <-renewNow:
			renewNow = d.renewNow()
			d.putInstance(as)
			if err := d.renew(agentID, as.session); !errors.Is(err, directory.ErrSuperseded) {
				continue
			}
		case <-renew:
			if err := d.renew(agentID, as.session); !errors.Is(err, directory.ErrSuperseded) {
				continue
			}
		case <-record:
			if time.Since(as.instanceAt) >= instanceTTL/3 {
				d.putInstance(as)
			}
			continue
		case <-replaced:
			if !d.carries(agentID, as) {
				return errReplacedSessionStatus
			}
			continue
		case <-replacedBound:
			return errReplacedSessionStatus
		case <-leaving:
			leaving = nil
			if as.moves && d.podDialer != nil {
				// The agent moves (agent_move.go) and closes this stream with
				// its old connection; its new session takes the record.
				renew, renewNow = nil, nil
				continue
			}
			t := time.NewTimer(drainJitter(d.drainWindow))
			defer t.Stop()
			leave = t.C
			continue
		case <-leave:
			return status.Error(codes.Unavailable, errServerRestarting.Error())
		case err := <-recvDone:
			return err
		case <-ended:
			return context.Cause(streamCtx)
		case <-as.Done:
			return nil
		case <-as.silent:
			return errAgentLinkSilent
		}
		if frame == nil { // superseded: the agent connected to another replica since
			renew, renewNow = nil, nil
			if as.movingAway.Load() {
				// Moved: the agent closes it once its sessions ended; new
				// ones go where the record points (spec/README.md finding 22).
				d.yield(agentID, as)
				continue
			}
			// A takeover (a rolling update's new pod): the sessions open on
			// this connection finish here, new ones go to the new one
			// (TestTCPTakeoverOnAnotherReplicaLetsOpenSessionsFinish).
			if !d.yield(agentID, as) {
				return errReplacedSessionStatus
			}
			// ponytail: a 500 ms check of a replaced stream's sessions, at
			// most as.keep; a signal from removeSession if
			// takeovers become frequent.
			check := time.NewTicker(500 * time.Millisecond)
			defer check.Stop()
			bound := time.NewTimer(as.keep)
			defer bound.Stop()
			replaced, replacedBound = check.C, bound.C
			continue
		}
		if err := stream.Send(frame); err != nil {
			return err
		}
		// A data connection buffers frames: one write for all that
		// were queued.
		if flush != nil && len(as.SendCh) == 0 {
			if err := flush.Flush(); err != nil {
				return err
			}
		}
		if frame.GetSessionId() == tcpHeartbeatControlSessionID && !frame.GetOpen() && !frame.GetClose() && len(frame.GetData()) == 0 && d.onHeartbeat != nil && !as.drains {
			d.onHeartbeat(agentID)
		}
	}
}

// recvLoop dispatches frames from the agent (agent -> server) to sessions
// until the stream ends.
func (d *TCPDispatcher) recvLoop(as *tcpAgentStream, stream tcpFrameStream, onControl func(*pb.TCPData)) error {
	for {
		frame, err := stream.Recv()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if traceOn && traced(as) {
			err = traceRecv(as, frame, func() error { return d.recvFrame(as, frame, onControl) })
		} else {
			err = d.recvFrame(as, frame, onControl)
		}
		if err != nil {
			return err
		}
	}
}

// recvFrame applies one frame received from the agent.
func (d *TCPDispatcher) recvFrame(as *tcpAgentStream, frame *pb.TCPData, onControl func(*pb.TCPData)) error {
	// Control frames have session IDs starting with "_" and are not
	// dispatched to sessions.  They carry protocol-level signals such
	// as certificate rotation notifications.
	sid := frame.GetSessionId()
	metrics.AddTransferBytes(metrics.PathTCPGRPC, 0, len(frame.GetData()))
	if err := grpcCreditFrame(as.cr, frame); err != nil { // grants and charges
		return err
	}
	if sid == dataplane.EndAckSID {
		as.recvAck(frame)
		return nil
	}
	if sid == dataplane.EndDoneSID {
		as.recvDone(frame)
		return nil
	}
	if sid == dataplane.WindowSID {
		as.granted(frame)
	}
	if len(sid) > 0 && sid[0] == '_' {
		if onControl != nil && sid != dataplane.WindowSID {
			onControl(frame)
		}
		return nil
	}
	as.Dispatch(frame)
	return nil
}

// agentStream returns the stream a new session of agentID uses, or nil: one
// of the streams of its newest primary in turn when it opened several, its
// data connections only while it has any. An older primary of the agent
// (the connection a reconnect replaced, which may be dead and not yet
// noticed, or one a move leaves) and its auxiliary streams keep the
// sessions they carry and take no new one.
func (d *TCPDispatcher) agentStream(agentID string) *tcpAgentStream {
	as, _ := d.agentStreamOrSignal(agentID)
	return as
}

// attach adds a session to as or, when as takes no more (an auxiliary
// stream retiring, a stream ending), to another of the agent's streams. It
// returns the stream that took it, or nil when none is left.
func (d *TCPDispatcher) attach(agentID string, as *tcpAgentStream, id string, s *tcpSession) *tcpAgentStream {
	for as != nil && !as.addSession(id, s) {
		as = d.agentStream(agentID) // a stream stops taking sessions only after it left the rotation
	}
	if as != nil {
		as.openCredit(id, s) // before the open frame
	}
	return as
}

// agentStreamOrSignal is agentStream plus, when the agent has no stream, the
// channel closed at the next registration.
func (d *TCPDispatcher) agentStreamOrSignal(agentID string) (*tcpAgentStream, <-chan struct{}) {
	d.Mu.RLock()
	defer d.Mu.RUnlock()
	cur := d.Streams[agentID] // the newest primary
	if cur == nil {
		return nil, d.registered
	}
	all := d.All[agentID]
	n := 0
	for _, as := range all {
		if primaryOf(as) == cur {
			n++
		}
	}
	if n <= 1 {
		return cur, nil
	}
	pick := d.nextPick.Add(1)
	k := int(pick % uint64(n)) // #nosec G115 -- k < n, a slice length
	for _, as := range all {
		if primaryOf(as) != cur {
			continue
		}
		if k == 0 {
			return as, nil
		}
		k--
	}
	return cur, nil
}

// nextRegistration is closed at the next registration of a primary
// stream here, of any agent.
func (d *TCPDispatcher) nextRegistration() <-chan struct{} {
	d.Mu.RLock()
	defer d.Mu.RUnlock()
	return d.registered
}

// agentStreamWait is how long a connection for an agent that has no stream
// waits for one to register (an agent reconnecting after a relay restart or
// a network blip). It is what the three polls it replaced could wait.
const agentStreamWait = 1500 * time.Millisecond

// streamFor returns agentID's stream on this relay. It waits up to
// agentStreamWait for one to register (an agent reconnecting here) unless the
// inventory places the agent on another replica: a visitor that landed on
// another replica than its agent is forwarded at once, not after the wait.
func (d *TCPDispatcher) streamFor(ctx context.Context, agentID string) *tcpAgentStream {
	if as := d.agentStream(agentID); as != nil {
		return as
	}
	if d.podDialer != nil && d.streamerIPInventory != nil {
		ip, err := d.streamerIPInventory.GetIP(ctx, agentID)
		if err == nil && ip != "" && ip != viper.GetString("loopback") || errors.Is(err, directory.ErrUnavailable) {
			return nil // forwarded; with no directory, refused there at once
		}
	}
	return d.waitAgentStream(ctx, agentID, agentStreamWait)
}

// waitAgentStream returns agentID's stream, waiting up to wait for one to
// register. It wakes on the registration itself, not on a poll interval.
func (d *TCPDispatcher) waitAgentStream(ctx context.Context, agentID string, wait time.Duration) *tcpAgentStream {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		as, registered := d.agentStreamOrSignal(agentID)
		if as != nil {
			return as
		}
		select {
		case <-registered:
		case <-timer.C:
			return d.agentStream(agentID)
		case <-ctx.Done():
			return nil
		}
	}
}

// ---------------------------------------------------------------------------
// tcpSession -- per-connection state
// ---------------------------------------------------------------------------

// tcpSession is one TCP connection within an agent stream. The agent's
// bytes for its client wait in recvQ until the client takes them: a client
// connection's writer (handleLocalConn), an in-process conn's reader
// (DialAgent) or the replica link session to the replica that holds the
// client (serveLinkTCP).
type tcpSession struct {
	recvQ *bytequeue.Queue
	// tr names the session in its stream's trace (-tags relaytrace); no
	// room without.
	tr traceSess
	// credit returns the session's credit for popped bytes (openCredit).
	credit func(n int)
	// abort cuts the session's client once the session is lost; set
	// before the session is attached.
	abort func()
	lost  atomic.Bool // its stream ended under it (CloseAll), not ended
	// aborted: the agent's whole close with the abort flag came before
	// its half close (Dispatch), not ended. wholeEnd: one without the flag
	// did, a clean end: its client gets the queued tail, then EOF.
	aborted, wholeEnd atomic.Bool
	// cause is why the session was aborted, when an end said so (the
	// agent's TCPData.abort_reason, inProcConn.AbortWith): its reader's error.
	cause atomic.Pointer[link.Abort]
	// selfHalf: the client half-closed (closeWrite); peerHalf: the agent
	// did (peerClosedWrite). Both end the session (markClosed) once the
	// agent acked the client's half close (acked).
	selfHalf, peerHalf atomic.Bool
	// halfSent: the client's half close is in the outbox (closeWrite),
	// after selfHalf: awaitAck waits for its ack only then (ackPending).
	halfSent atomic.Bool
	// endMu orders selfHalf, peerHalf and acked with the decisions taken
	// on them.
	endMu sync.Mutex
	acked bool // under endMu
	// ackCh closes once acked; doneCh once the agent reported the
	// client's half close delivered (recvDone); grants counts the
	// session's window updates (granted); doneSent: the agent's half close
	// was reported delivered (sendDone).
	ackCh, doneCh     chan struct{}
	ackOnce, doneOnce sync.Once
	grants            atomic.Int64
	doneSent          atomic.Bool
	// ackWait: awaitAck started; ackOver closes once the wait for the ack
	// ended without it (the stream's end, giveUp).
	ackWait     atomic.Bool
	ackOver     chan struct{}
	ackOverOnce sync.Once
	// wmu orders an inProcConn's data frames with its close (closeWrite,
	// inProcConn.Close), a half close with the abort: none goes after it.
	wmu       sync.Mutex
	abortSent atomic.Bool // its whole close (abort) was sent, or the agent or stream ended it (abort)

	closed    chan struct{}
	closeOnce sync.Once
}

func newTCPSession() *tcpSession {
	s := &tcpSession{recvQ: bytequeue.New(tcpGRPCWindow), closed: make(chan struct{}), ackCh: make(chan struct{}), doneCh: make(chan struct{}), ackOver: make(chan struct{})}
	s.recvQ.OnPop(s.popped)
	return s
}

func (s *tcpSession) popped(n int) {
	if traceOn {
		traceRead(s, n)
	}
	if s.credit != nil {
		s.credit(n)
	}
}

// endAckWait ends the wait for the agent's ack without it (ackOver).
func (s *tcpSession) endAckWait() { s.ackOverOnce.Do(func() { close(s.ackOver) }) }

// isClosed reports whether the session is done (markClosed).
func (s *tcpSession) isClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

// markClosed records that the session is done (the agent's close, or its
// client went away). Its queue stays poppable until drained, so data sent
// before the close is delivered.
func (s *tcpSession) markClosed() {
	s.closeOnce.Do(func() { close(s.closed) })
	s.recvQ.Close()
}

// lose ends a session its stream ended under; it reports whether the
// session was lost: the agent had neither closed nor half-closed it, or
// had not acked the client's half close.
func (s *tcpSession) lose() bool {
	select {
	case <-s.closed:
		return false
	default:
	}
	s.endMu.Lock()
	lost := !s.peerHalf.Load() || s.selfHalf.Load() && !s.acked // its tail may not have reached the agent
	s.endMu.Unlock()
	if lost {
		s.lost.Store(true) // before the queue closes: its reader sees it
	}
	s.markClosed()
	return lost
}

// endErr is what a reader of the session's drained queue gets: io.EOF,
// errTCPSessionLost for a lost session, errTCPSessionAborted for one the
// agent aborted.
func (s *tcpSession) endErr() error {
	switch {
	case s.lost.Load():
		return errTCPSessionLost
	case s.cause.Load() != nil:
		return s.cause.Load()
	case s.aborted.Load():
		return errTCPSessionAborted
	}
	return io.EOF
}

// errTCPSessionLost ends a session whose agent stream ended under it: a
// join passes it on as link.CodeConnLost.
var errTCPSessionLost = status.Error(codes.Unavailable, "tcp session lost: the agent's stream ended")

// errTCPSessionAborted ends a session the agent aborted (a whole close
// with TCPData.abort before its half close: its target's read error, a
// stall reset, a refused open): the bytes before it may be short of the
// whole stream (spec/README.md finding 15).
var errTCPSessionAborted = status.Error(codes.Aborted, "tcp session reset by the agent")

// credentialEnded reports whether primary as ended because its credential
// was revoked or expired (identity.Ended): its agent link ends with it,
// and its token binds no connection.
func (as *tcpAgentStream) credentialEnded() bool {
	return as.held != nil && identity.Ended(context.Cause(as.held))
}
