// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/pathswitch"
	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/nfltr/relay/client/dgram"
	"github.com/nfltr/nfltr/relay/client/internal/relaydial"
	"github.com/nfltr/nfltr/relay/client/internal/relaynames"
	"github.com/nfltr/nfltr/relay/client/tlsend"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/quic-go"
)

// DirectMachine is a client's organisation identity for direct paths:
// its certificate, and the check of an agent machine's (client/orgid's
// Identity: the chain to the root, the name the session asked for,
// NotAfter, CRL).
type DirectMachine interface {
	Certificate() (*tls.Certificate, error)
	CheckServer(certs []*x509.Certificate, name string, now time.Time) (time.Time, error)
}

// DirectClientConfig is what a client's direct paths use. Every policy
// is the caller's: whether a session asks (DirectClient.Start), its mode
// (DirectSession.Run).
type DirectClientConfig struct {
	Machine DirectMachine
	// pc, tests: the endpoint's socket (nil: a new UDP socket)
	pc net.PacketConn
	// picked, tests: each path choice that compared goodputs (WithPicks)
	picked func(verdict string)
	// names is its Dialer's memory of the relay's addresses (nil: its own)
	names *relaynames.Names
	// paths gets the tries for a direct path and its connections
	// (relaydial.WithPathLog; nil: nobody)
	paths *PathLog
	// Relayed opens a session through the relay to agent's
	// DirectServiceName (organisation mode), answered: a control
	// exchange's or a fallback's stream. Its bytes are this file's.
	Relayed func(ctx context.Context, agent string) (net.Conn, error)
	// RelayedGroup opens a session through the relay to the group dial
	// name (<service>@<group>, its service), the instances exclude names
	// (machine names) left out, answered: a group dial's first control
	// exchange toward an instance; or by name (<where>/<service>,
	// pb.TCPData.Name), an open by name's that the machine took. nil:
	// group-dialled and name-dialled sessions stay relayed.
	RelayedGroup func(ctx context.Context, name string, exclude []string) (net.Conn, error)
	// QADTLS is the TLS QAD dials the relay at addr with.
	QADTLS func(addr string) *tls.Config
	// OwnQAD is the QAD address of the client's own relay (its agent
	// link's UDP port, host:port), asked beside the one the agent's offer
	// names and taken when that one gives no answer (the client cannot
	// reach the agent's relay, the offer names none); "": none.
	OwnQAD string
	// NetMonitor, when set, is this host's own network changes
	// (NewNetMonitor's, or an embedder's): on each, once its burst settled
	// (100 ms), the client runs NetChange, then closes each direct
	// connection whose route now leaves from another source address and
	// punches that pair again at once from the new one (at most once per
	// 2 s); its sessions are relayed meanwhile. nil: the liveness
	// timers notice a change, as before. Close closes it.
	NetMonitor NetMonitor
	// NetChange is the caller's re-check of its own link to the relay on
	// each change (nfnet's closes the data connections whose local address
	// is gone), run first: the fallbacks the direct re-check starts dial
	// the relay anew.
	NetChange func()
	// Remaining, when set, is the bytes the client's transfer still has
	// to receive (< 0: not known): its sessions then keep a direct path
	// only while the relay route is not clearly faster (pathpick.go): a
	// LAN path always, any other compared by goodput after a dwell, back
	// to the relay route (reason ReasonRelayFaster) when that is at least
	// 1.5 times as fast. nil: not known, and a session's first move to a
	// direct path does not wait until the relay was measured: one that
	// carried nothing measurable is not compared.
	Remaining func() int64
	// Detach is how long a session lasts with no path before it ends (0: 30 s).
	Detach time.Duration
	// RelayOnly makes a client whose sessions stay on the relay and only attach
	// again there (RunNF1 with DirectRelayed): no socket is opened.
	RelayOnly bool
}

// Punch results and fallback reasons, as path events carry them.
const (
	ReasonWithheld     = "withheld"      // no control exchange (the relay withheld it, an agent without direct paths)
	ReasonOff          = reasonOff       // the agent's service takes no direct path
	ReasonNoQAD        = reasonNoAddr    // an end knows no address of its own
	ReasonNoAnswer     = "no_answer"     // no candidate answered the punch
	ReasonRefusedCert  = "refused_cert"  // a candidate answered with another certificate
	ReasonRefusedToken = "refused_token" // the answer did not prove the session
	ReasonDirectLost   = "direct_lost"   // the direct path died: back on the relay
	ReasonRelayLost    = "relay_lost"    // the relayed stream died: a new one
	ReasonRelayFaster  = "relay_faster"  // the relay route is clearly faster than the direct path (pathpick.go)
)

// Where a client's reflexive candidate came from, as DirectStats.QAD
// counts it (direct-paths doc, QAD against more than one relay).
const (
	QADAgentRelay = "agent_relay" // the relay the agent's offer names: the pair's rendezvous
	QADOwnRelay   = "own_relay"   // the client's own relay (OwnQAD): the agent's gave no answer
	QADNone       = "none"        // neither answered
	QADDiffer     = "differ"      // both answered, differently: the NAT is endpoint dependent (information, never policy)
)

// PathEvent is a session's change of path: Path direct or punched (Peer
// the agent's address) or relayed (Reason why).
type PathEvent struct {
	Path   string
	Reason string
	Peer   netip.AddrPort
	// NAT is the pair's NAT kinds at its last punch, the client's and the
	// agent's (NATEasy, NATHard, NATUnknown) in either order joined by
	// "-": easy-easy, easy-hard, easy-unknown, hard-hard, hard-unknown,
	// unknown-unknown; "" when the event followed no punch of the pair.
	NAT string
	// Attempts is the punch round's attempts that led to this event (at
	// most three); 0 when the event followed none (a session that joined
	// the pair's connection, a fallback, a backoff).
	Attempts int
}

// DirectStats are a client's direct-path counts: bytes per path (path
// frames included), punches by result, sessions by path, reflexive
// candidates by source (QADAgentRelay...). No label names a machine.
type DirectStats struct {
	DirectSent, DirectReceived, RelayedSent, RelayedReceived uint64
	PunchedSent, PunchedReceived                             uint64 // PathPunched's: not counted direct
	Punches                                                  map[string]uint64
	Sessions                                                 map[string]int
	QAD                                                      map[string]uint64
}

// pathBytes are one path's byte counts.
type pathBytes struct{ sent, recv atomic.Uint64 }

// DirectClient is a client process's direct paths: its DirectEndpoint,
// one direct connection per agent (a quiclink Node dialling by Punch) and
// the sessions that asked.
type DirectClient struct {
	cfg  DirectClientConfig
	ep   *DirectEndpoint
	node *quiclink.Node
	// detach: a session with no stream (or only re-attaches reset within a
	// second) this long ends; the agent's pathswitch default
	detach time.Duration
	// repunch: a pair whose direct connection died punches again at once
	// (netRepunch after its last punch at the soonest): the agent's address
	// may have changed, and a fresh exchange learns the new one. A second in
	// a row that died within this of its punch waits this long after it;
	// directBackoff[0]
	repunch time.Duration
	// qadGrace: how long the own relay's QAD answer is waited for once the
	// agent's relay's is in (only to see whether they differ)
	qadGrace time.Duration
	// anonBound: how long a session to an address served with no account
	// waits for its direct path (nf1AnonDirectBound)
	anonBound time.Duration
	// ended: whether a pair's connection is over, its context's word (a
	// test's stand-in: quic-go ends a dying connection's streams first)
	ended func(*quic.Conn) bool
	// punchBound: one attempt's dials (the design's 5 s)
	punchBound time.Duration
	sprays     sprayed // the birthday sprays, by pair (direct_birthday.go)
	// attempted: tests see each punch attempt's account
	attempted func(punchAttempt)
	// source: the source address the host's routing picks toward a peer
	// now (routeSource; a test's stand-in)
	source func(netip.AddrPort) (netip.Addr, bool)
	// netSettle: how long a change's burst (an address removed, one
	// added, the routes after them) is coalesced into one re-check
	netSettle time.Duration
	// netRepunch: after a change, a pair punches again once its last punch
	// is this old (a flapping interface punches no more often)
	netRepunch time.Duration
	watched    chan struct{} // closed once watch returned (NetMonitor)
	// known: the last address check's answer (any relay's), sent with
	// the next exchange's first message; nil before the first and after
	// a network change
	known atomic.Pointer[netip.AddrPort]
	// checking: closed once the last check (startCheck) ended
	checking atomic.Pointer[chan struct{}]
	picking  chan struct{} // closed once the pickLoop running now returned (nil: none runs); mu
	// punching bounds every punch: Close ends it (stopPunch), since a punch
	// waits for a late probe even once the socket is closed
	punching  context.Context
	stopPunch context.CancelFunc

	directN, punchedN        pathBytes // by path (PathDirect, PathPunched)
	relayedSent, relayedRecv atomic.Uint64

	mu       sync.Mutex
	pairs    map[string]*directPair
	punches  map[string]uint64
	qad      map[string]uint64
	sessions map[*DirectSession]struct{}
}

// pairLock is a mutex whose wait is a channel's: tryDirect holds it
// across a punch's timed waits, and a goroutine waiting on a sync.Mutex
// is not durably blocked, so in a testing/synctest bubble the clock those
// waits need would never advance. The zero value is unlocked.
type pairLock struct {
	once sync.Once
	ch   chan struct{}
}

func (l *pairLock) Lock() {
	l.once.Do(func() { l.ch = make(chan struct{}, 1) })
	l.ch <- struct{}{}
}

func (l *pairLock) Unlock() { <-l.ch }

// directPair is the client's state toward one agent: the direct
// connection, the candidates its next punch dials, the backoff. A group
// dial's pair is one instance: its key the name and the session's machine,
// its route (the agent the reserved service's opens go to) learnt from its
// first exchange's offer, <machine>.<agent>.
type directPair struct {
	mu      pairLock // one exchange at a time
	key     string   // DirectClient.pairs' and the Node's peer
	group   string   // <service>@<group>: a group dial's; "" a machine dial
	route   atomic.Pointer[string]
	machine string
	cands   []netip.AddrPort
	own     ownAddrs // the addresses the agent knows itself, of the last punch (its messages' Own)
	offered ownAddrs // all it offered of the last punch
	// hopeless: no punch passes between the ends as the last one left them
	// known (hopeless); mu.
	hopeless bool
	refused  atomic.Bool // the last punch met a certificate the check refused
	q        *quic.Conn
	qk       []byte
	fails    int
	next     time.Time
	punched  time.Time                // the last punch's start
	early    atomic.Pointer[NF1Early] // the control session opened beside its first session, until a punch takes it (NF1Route.Early)
	nf1      *NF1Route                // a capability address's pair (direct_nf1.go); nil: organisation mode
	sni      string                   // ... the server name of its last punch (the punching session's); mu
	nat      atomic.Pointer[string]   // natPair at its last punch
	// live is q, its peer and the source address it left from, read
	// without mu by a re-check after a network change (netChanged)
	live atomic.Pointer[livePath]
	idle atomic.Pointer[time.Timer] // ends q and the watch (left)
	// changes counts the network changes, of either end, that came with no
	// direct path up or ended it; seen is their count as the last round
	// began (mu): a round since the last one is due without the backoff
	// (due)
	changes atomic.Uint64
	seen    uint64
	// tag is the last exchange's in which both ends had the other's
	// candidates; mu. unhear stops listening for it between rounds (hear)
	tag    []byte
	unhear func()
	// young counts the direct connections in a row that died within pathLasts
	// of their punch, with no network change known since; mu (noticeDeath)
	young int
	// watching: the pair's watch was begun; unwatch ends it (DirectClient.mu;
	// direct_word.go)
	watching atomic.Bool
	unwatch  context.CancelFunc
	pk       pickState // the path choice (pathpick_run.go)
	// instance, non-zero, is the one agent process whose sessions the pair
	// is for (holderPair). serves is the process that took a session on q,
	// once one did.
	instance dataplane.Instance
	serves   atomic.Pointer[servedBy]
}

// servedBy: connection q is agent process instance's.
type servedBy struct {
	q        *quic.Conn
	instance dataplane.Instance
}

// peer names the machine or the address p is toward, whatever service or
// process of it: what bounds where it has this machine send (aim).
func (p *directPair) peer() string {
	if p.nf1 != nil {
		return "nf1:" + hex.EncodeToString(p.nf1.Addr.RID[:])
	}
	return p.machine
}

// natOf is p's NAT pair at its last punch; "" none.
func (p *directPair) natOf() string {
	if n := p.nat.Load(); n != nil {
		return *n
	}
	return ""
}

// livePath is a pair's punched connection, as a network change re-checks it.
type livePath struct {
	q    *quic.Conn
	peer netip.AddrPort
	src  netip.Addr // invalid: no route was known
}

// directBackoff is the wait after the nth failed punch round toward a
// pair (at most three rounds in ten minutes after the first two: the
// design's bound; a round is up to punchAttempts attempts).
var directBackoff = []time.Duration{20 * time.Second, time.Minute, 10 * time.Minute}

// pathLasts is how long a direct connection lives that says its pair has a
// good path: the longest a pair waits for its next one (spec/PunchAgain.tla
// Long).
const pathLasts = 10 * time.Minute

// NewDirectClient opens the client's endpoint.
func NewDirectClient(cfg DirectClientConfig) (*DirectClient, error) {
	if cfg.RelayOnly {
		d := &DirectClient{cfg: cfg, detach: cmp.Or(cfg.Detach, directDetach), pairs: map[string]*directPair{}, sessions: map[*DirectSession]struct{}{}, watched: make(chan struct{})}
		d.punching, d.stopPunch = context.WithCancel(context.Background())
		close(d.watched)
		return d, nil
	}
	ep, err := newDirectEndpoint(cfg.pc)
	if err != nil {
		return nil, err
	}
	if cfg.names != nil {
		ep.names = cfg.names
	}
	d := &DirectClient{cfg: cfg, ep: ep, detach: cmp.Or(cfg.Detach, directDetach), anonBound: nf1AnonDirectBound, repunch: directBackoff[0], qadGrace: 250 * time.Millisecond, ended: connEnded, punchBound: 5 * time.Second, pairs: map[string]*directPair{}, punches: map[string]uint64{},
		qad: map[string]uint64{}, sessions: map[*DirectSession]struct{}{}, source: routeSource, netSettle: netSettle, netRepunch: netRepunch, watched: make(chan struct{})}
	d.punching, d.stopPunch = context.WithCancel(context.Background())
	d.node, err = quiclink.New(quiclink.Config{Dial: d.dial, Liveness: link.LivenessFast, Datagrams: true, Window: tcpDataWindow, MaxWindow: directMaxWindow})
	if err != nil {
		d.stopPunch()
		_ = ep.Close()
		return nil, err
	}
	if cfg.NetMonitor != nil {
		go d.watch(cfg.NetMonitor.Changes())
	} else {
		close(d.watched)
	}
	ep.keepSocket(d.netChanged) // every pair's next round is due on the new socket
	d.startCheck(cfg.OwnQAD, cfg.QADTLS)
	return d, nil
}

func init() {
	relaydial.DirectClient = func(ctx context.Context, cfg any) (any, error) {
		d, err := newDirectClientContext(ctx, cfg.(DirectClientConfig))
		if err != nil {
			return nil, err
		}
		return d, nil
	}
}

// newDirectClientContext is NewDirectClient on the socket
// agenttest.WithDirectNet put in ctx (a test's in-memory network; give it
// no NetMonitor there), else NewDirectClient (nfnet calls it through
// relaydial.DirectClient); with ctx's DeviceNet, its host candidates and
// network changes are that one's too (beside cfg.NetMonitor's).
func newDirectClientContext(ctx context.Context, cfg DirectClientConfig) (*DirectClient, error) {
	if dev := DeviceNetFrom(ctx); dev != nil { // its changes are the host's network's
		cfg.NetMonitor = dev.monitor(cfg.NetMonitor)
	}
	cfg.picked, cfg.names = relaydial.PicksFrom(ctx), relaydial.NamesFrom(ctx)
	cfg.paths, _ = relaydial.PathLogFrom(ctx).(*PathLog)
	udp := relaydial.UDPFrom(ctx)
	if udp == nil || cfg.RelayOnly {
		d, err := NewDirectClient(cfg)
		if err == nil && d.ep != nil {
			d.ep.hostsFrom(ctx)
		}
		return d, err
	}
	cfg.pc = udp()
	cfg.OwnQAD = "" // no address check: the socket's own address is its one candidate (and a relay's name resolves nowhere here)
	d, err := NewDirectClient(cfg)
	if err != nil {
		_ = cfg.pc.Close()
		return nil, err
	}
	d.ep.inMemory()
	d.ep.again.open = func(int) (net.PacketConn, error) { return udp(), nil }
	d.ep.hostsFrom(ctx)
	d.source = func(netip.AddrPort) (netip.Addr, bool) { return d.ep.ownAddr().Addr(), true } // the network's one route
	return d, nil
}

// startCheck runs check in the background (checking).
func (d *DirectClient) startCheck(own string, qtls func(string) *tls.Config) {
	done := make(chan struct{})
	d.checking.Store(&done)
	go func() {
		defer close(done)
		d.check(own, qtls)
	}()
}

// check asks the client's own relay own (OwnQAD) for this socket's address
// now, so the first exchange's first message carries it (known): at the
// start and after each network change, as iroh gathers at its start.
// Without an own relay the first exchange's answer is the first known.
// own and qtls are the config's, taken where check is started.
func (d *DirectClient) check(own string, qtls func(string) *tls.Config) {
	if qtls == nil || own == "" {
		return
	}
	if a, err := d.ep.QAD(context.Background(), own, qtls(own)); err == nil {
		d.known.CompareAndSwap(nil, &a)
	}
}

// early is this end's candidates for an exchange's first message: its
// host addresses and the address check known from before, room kept for
// the slow ones (the fresh check, the port mapping); none: the exchange
// keeps the order of candidates after the offer.
// With nothing known yet it waits for a check still running, qadGrace at
// most: the client's first session starts it, beside its own handshake,
// and a first message without the reflexive address costs the punch a
// retransmit (the agent's NAT not yet open toward it).
func (d *DirectClient) early() []netip.AddrPort {
	if c := d.checking.Load(); c != nil && d.known.Load() == nil {
		select {
		case <-*c:
		case <-time.After(d.qadGrace):
		}
	}
	known := d.known.Load()
	room := quiclink.MaxCandidates - 2
	if known != nil {
		room--
	}
	out := d.ep.hostCandidates()
	out = slices.Clone(out[:min(len(out), room)])
	if known != nil {
		out = append(out, *known)
	}
	return compactCandidates(out)
}

// The network change re-check's bounds (DirectClientConfig.NetMonitor).
const (
	netSettle  = 100 * time.Millisecond
	netRepunch = 2 * time.Second
)

// watch re-checks the paths after each change ch reports, once its burst
// settled: at most one re-check per netSettle, however the host flaps.
func (d *DirectClient) watch(ch <-chan struct{}) {
	defer close(d.watched)
	eachSettled(ch, d.netSettle, d.netChanged)
}

// netChanged re-checks the relay link (NetChange), then each pair's
// direct connection: one whose route toward the agent now leaves from
// another source address (or none) is dead, as the agent sees its
// packets from a new address or router mapping (QUIC's server end does
// not migrate), so it is closed now; its sessions fall back to the relay
// and the pair punches again at once (noticeDeath). A connection whose
// route is unchanged stays. (link spec/DirectPath.tla ReCheck.) A pair
// with no direct path starts its next round at once, whatever its backoff:
// the last one failed on another network (spec/PunchAgain.tla Prompt).
func (d *DirectClient) netChanged() {
	if f := d.cfg.NetChange; f != nil {
		f()
	}
	d.known.Store(nil) // the old network's address
	d.ep.forgetNAT()
	d.startCheck(d.cfg.OwnQAD, d.cfg.QADTLS)
	d.mu.Lock()
	pairs := slices.Collect(maps.Values(d.pairs))
	d.mu.Unlock()
	for _, p := range pairs {
		p.pk.changed.Store(true)
		lp := p.live.Load()
		if lp == nil || d.ended(lp.q) {
			d.again(p) // none, or a punch in flight: the next is from the new network
			continue
		}
		if src, ok := d.source(lp.peer); ok && src == lp.src {
			continue
		}
		p.changes.Add(1)
		_ = lp.q.CloseWithError(quiclink.CodeDone, "network change")
	}
}

// again makes p's next round due (due) and wakes its sessions to begin it:
// a network changed at one end, and p has no direct path.
func (d *DirectClient) again(p *directPair) {
	p.changes.Add(1)
	d.mu.Lock()
	ss := slices.Collect(maps.Keys(d.sessions))
	d.mu.Unlock()
	for _, s := range ss {
		if s.pairNow() == p {
			select {
			case s.changed <- struct{}{}:
			default:
			}
		}
	}
}

// due is when p's next round may begin: at its backoff's end, or, once a
// network changed since the last one began, netRepunch after that beginning
// (a flapping interface, or a relay that opens no control session, starts no
// more: spec/PunchAgain.tla StormBounded); p.mu held.
func (d *DirectClient) due(p *directPair) time.Time {
	if at := p.punched.Add(d.netRepunch); p.changes.Load() != p.seen && at.Before(p.next) {
		return at
	}
	return p.next
}

// hear listens, between two rounds of p, for the agent's probes with the
// last exchange's tag: it sends them again once its own network changed
// (directServer.netChanged), and this end then begins the next round, which
// the agent cannot (spec/PunchAgain.tla Change "heard"); p.mu held.
func (d *DirectClient) hear(p *directPair) {
	if p.tag != nil {
		p.unhear = d.ep.onProbe(p.tag, func() { d.again(p) })
	}
}

// Stats are the client's counts now.
func (d *DirectClient) Stats() DirectStats {
	st := DirectStats{DirectSent: d.directN.sent.Load(), DirectReceived: d.directN.recv.Load(),
		PunchedSent: d.punchedN.sent.Load(), PunchedReceived: d.punchedN.recv.Load(),
		RelayedSent: d.relayedSent.Load(), RelayedReceived: d.relayedRecv.Load(),
		Sessions: map[string]int{PathDirect: 0, PathPunched: 0, PathRelayed: 0}}
	d.mu.Lock()
	defer d.mu.Unlock()
	st.Punches = maps.Clone(d.punches)
	st.QAD = maps.Clone(d.qad)
	for s := range d.sessions {
		st.Sessions[s.c.Path()]++
	}
	return st
}

func (d *DirectClient) count(result string) {
	d.mu.Lock()
	d.punches[result]++
	d.mu.Unlock()
}

// reflexive is this socket's address as a relay sees it, at most one: the
// answer of agentRelay (the offer's QAD), else that of the client's own
// relay (OwnQAD), asked at once beside it. Never both: they differ only
// under an endpoint-dependent NAT, where neither reaches the agent. With
// the agent's relay's answer in, the own one is waited for qadGrace at
// most (an own address that never answers delays no punch).
func (d *DirectClient) reflexive(ctx context.Context, agentRelay string) []netip.AddrPort {
	if d.cfg.QADTLS == nil {
		return nil
	}
	ownc := make(chan netip.AddrPort, 1)
	if o := d.cfg.OwnQAD; o != "" && o != agentRelay {
		go func() { a, _ := d.ep.QAD(ctx, o, d.cfg.QADTLS(o)); ownc <- a }()
	} else {
		close(ownc)
	}
	var theirs, own netip.AddrPort
	if agentRelay != "" {
		theirs, _ = d.ep.QAD(ctx, agentRelay, d.cfg.QADTLS(agentRelay))
		go d.ep.measureEDM(ctx, agentRelay, d.cfg.QADTLS(agentRelay), theirs)
	}
	if !theirs.IsValid() {
		own = <-ownc
	} else {
		select {
		case own = <-ownc:
		case <-time.After(d.qadGrace):
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if theirs.IsValid() && own.IsValid() && theirs != own {
		d.qad[QADDiffer]++
	}
	switch {
	case theirs.IsValid():
		d.qad[QADAgentRelay]++
		d.known.Store(&theirs)
		return []netip.AddrPort{theirs}
	case own.IsValid():
		d.qad[QADOwnRelay]++
		d.known.Store(&own)
		return []netip.AddrPort{own}
	}
	d.qad[QADNone]++
	return nil
}

// pair is the client's pair toward agent as dialled, the session's
// machine machine: per agent for a machine dial, per instance for a group
// dial (<service>@<group>) or an open by name (<where>/<service>), whose
// route the first exchange learns.
func (d *DirectClient) pair(agent, machine string) *directPair {
	key, group := agent, ""
	if _, _, ok := dialledName(agent); ok {
		key, group = agent+" "+machine, agent
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.pairs[key]
	if p == nil {
		p = &directPair{key: key, group: group, machine: machine}
		if group == "" {
			p.route.Store(&agent)
		}
		d.pairs[key] = p
	}
	return p
}

// enter makes s, whose pair is p, a running session, and returns its pair:
// p, or the one that took p's place as p was forgotten meanwhile (left).
func (s *DirectSession) enter(p *directPair) *directPair {
	s.d.mu.Lock()
	s.d.sessions[s] = struct{}{}
	s.d.mu.Unlock()
	return s.take(p)
}

// take makes p, or the pair in its place, that of s.
func (s *DirectSession) take(p *directPair) *directPair {
	s.d.mu.Lock() // not under s.mu
	own := s.d.pairs[p.key]
	if own == nil {
		own = p
		s.d.pairs[p.key] = p
	}
	s.d.mu.Unlock()
	s.mu.Lock()
	s.pair = own
	s.mu.Unlock()
	return own
}

// holderPair is p for the sessions of agent process i alone: its own
// connection, beside p's to another process.
func (d *DirectClient) holderPair(p *directPair, i dataplane.Instance) *directPair {
	h := sha256.Sum256(i[:])
	key := p.key + "#" + hex.EncodeToString(h[:8]) // a peer's name: never the instance itself
	d.mu.Lock()
	own := d.pairs[key]
	if own == nil {
		own = &directPair{key: key, group: p.group, machine: p.machine, nf1: p.nf1, instance: i}
		own.route.Store(p.route.Load())
		d.pairs[key] = own
	}
	d.mu.Unlock()
	d.pickStart(own)
	return own
}

// pairNow is the session's pair.
func (s *DirectSession) pairNow() *directPair {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pair
}

// toHolder gives a session on p, whose connection is another process's
// than the one that holds the session, that process's own pair: another
// agent serves the address too, or a new process took the agent over while
// the old one finishes its sessions. A move to p's connection is refused,
// once a second while p lives, and no byte passes between the refusals
// (relay-core relaycoretest
// TestReattachReachesItsProcessNF1, two agents).
func (s *DirectSession) toHolder(p *directPair) bool {
	i := s.first.told.instance()
	if i.IsZero() || p.instance == i || p.nf1 == nil && p.routeOf() == "" {
		return false
	}
	s.take(s.d.holderPair(p, i))
	s.d.left(p)
	return true
}

// anothers reports whether p's connection is known as another process's
// than s's; p.mu held.
func (s *DirectSession) anothers(p *directPair) bool {
	by, i := p.serves.Load(), s.first.told.instance()
	return by != nil && by.q == p.q && !i.IsZero() && by.instance != i
}

// groupName splits a group dial's name, <service>@<group>.
func groupName(agent string) (service, group string, ok bool) {
	service, group, ok = strings.Cut(agent, "@")
	return service, group, ok && agentservices.ValidName(service) && agentservices.ValidLabel(group)
}

// dialledName is the protocol a control exchange of a pair that knows no
// route yet offers, and its service: a group dial's (<service>@<group>)
// group form, an open by name's (<where>/<service>, the machine took it)
// machine form.
func dialledName(agent string) (proto, service string, ok bool) {
	if svc, group, ok := groupName(agent); ok {
		return GroupALPN(svc, group), svc, true
	}
	where, svc, ok := strings.Cut(agent, "/")
	if !ok || where == "" || !agentservices.ValidName(svc) {
		return "", "", false
	}
	return MachineALPN(where, svc), svc, true
}

// routeOf is the agent p's reserved-service opens go to; "": none known
// (a group dial's pair before its first exchange).
func (p *directPair) routeOf() string {
	if r := p.route.Load(); r != nil {
		return *r
	}
	return ""
}

// DirectSession is a client session framed inside its end-to-end TLS
// (link pathswitch on the admitted TLS: Start, FixedSession).
type DirectSession struct {
	d     *DirectClient // nil: a session that never moves (FixedSession)
	c     *pathswitch.Conn
	nc    *psConn
	done  <-chan struct{} // the session is over (psConn.ended)
	first pathStream      // epoch 0's stream
	raw   net.Conn        // epoch 0's relayed stream under its TLS
	dg    *sessionDatagrams
	moved chan struct{} // a fallback happened: the loop tries again
	// changed: a network changed with the session relayed: the loop tries
	// again, unless the session went direct meanwhile (wake)
	changed chan struct{}
	// direct is closed at the session's first direct path; anon: the
	// address is served with no account (nf1.HintAnonymous): direct only,
	// ended with nf1.ErrDirectRequired (err) when no direct path forms
	// within the client's anonBound or the one it had dies
	direct     chan struct{}
	directOnce sync.Once
	anon       bool
	err        atomic.Pointer[error] // why this end ended it: the address's rule, or its stream's own end (endedBy)
	gaveUp     chan struct{}         // closed with err set (the abort lingers until Done)
	gaveUpOnce sync.Once
	// falling: one fallback at a time, so that a stream end while another
	// waits out its second does not re-attach beside it; a channel, not a
	// mutex: the holder waits on time, and a goroutine blocked on a mutex
	// stops a testing/synctest bubble's clock (the wait never ends)
	falling chan struct{}
	refused chan struct{} // forgotten was called: a fallback waiting for its second looks again

	mu      sync.Mutex
	key     []byte
	service string
	mode    DirectMode
	on      func(PathEvent)
	pair    *directPair
	// moveAfter holds the first move (NF1Route.MoveAfter); nil: nothing does
	moveAfter <-chan struct{}
	moveAt    time.Time    // the last fallback's move
	epoch     uint64       // the last move's stream (either path)
	heard     *atomic.Bool // that stream's peer answered (a RESUME, the agent's token)
	lostAt    time.Time    // since then no re-attached stream was answered
	gone      bool         // the agent refused a re-attach (forgotten), read with isGone
}

// Start frames a session for direct paths inside its admitted TLS tc (on
// raw, its relayed stream: relay spec/proverif direct_once.pv epoch 0; an
// organisation session's TLS after its head exchange, an address's
// nf1.ClientTLSFramed): pathswitch runs on tc and the session's bytes on
// Conn, each later epoch a channel of its own (the direct QUIC
// connection, a fresh TLS per relayed re-attach), so a direct path seals
// each byte once and every acknowledgement, end and reset of the session
// is sealed on every path. Run (RunNF1) starts its moves.
func (d *DirectClient) Start(raw net.Conn, tc *tlsend.Conn) *DirectSession {
	return d.start(tc, raw, raw, tellsInstance(tc.ConnectionState()))
}

// StartUntold is Start of a session whose agent tells no instance: a
// share's (Service.Share), which one process serves, and one of an address
// served with no account (nf1.HintAnonymous), which nothing re-attaches.
// Its re-attach names no process and goes where any open does. Both ends
// know which it is before the session starts: a share by how its address
// came (nfnet.Target.Share), the other by the listener's signed hints. The
// bytes of a share's session are the apps' in the stores: a change to
// them breaks a transfer between two versions (make smoke-test-share-skew).
func (d *DirectClient) StartUntold(raw net.Conn, tc *tlsend.Conn) *DirectSession {
	return d.start(tc, raw, raw, false)
}

// FixedSession frames a session that never moves inside its admitted TLS
// tc (on raw), as Start does: one with direct paths off, with no socket
// for them, or into another organisation, which the relay gives neither a
// control session nor a re-attach. It has the one stream, whose end is
// the session's end at once (fallback: no token to re-attach with), so a
// nil Close of its Conn is the far end's own word as a movable session's
// is (relay spec/ConfirmedEnd.tla). Run is never called on it.
func FixedSession(raw net.Conn, tc *tlsend.Conn) *DirectSession {
	return (*DirectClient)(nil).start(tc, raw, raw, tellsInstance(tc.ConnectionState()))
}

// start frames a session on first; told: its agent tells its instance ahead
// of the path layer's first frame.
func (d *DirectClient) start(first, addrs, raw net.Conn, told bool) *DirectSession {
	s := &DirectSession{d: d, moved: make(chan struct{}, 1), changed: make(chan struct{}, 1), heard: new(atomic.Bool), direct: make(chan struct{}), gaveUp: make(chan struct{}), falling: make(chan struct{}, 1), refused: make(chan struct{}, 1)}
	s.heard.Store(true) // the session's TLS ran on it
	cfg := pathswitch.Config{OnStreamEnd: s.fallback, Linger: psLinger, Window: tcpDataWindow, MaxWindow: directMaxWindow}
	s.first = pathStream{Conn: first}
	if told {
		s.first.told = new(firstRead)
	}
	if d != nil {
		s.first.sent, s.first.recv, cfg.Detach = &d.relayedSent, &d.relayedRecv, d.detach
	}
	s.raw = raw
	if d == nil {
		// A session that never moves is over once its one stream ended
		// clean (the agent's FIN, after both directions ended and were
		// acknowledged), whether or not its program calls Close: nothing
		// is left to wait for, and its Done ends what watches it. Any
		// other end of the stream is fallback's (with why).
		s.first.end, s.first.wordFirst = &streamEnd{}, true
	}
	// A stream already dead ends inside pathswitch.Client, on a goroutine
	// of its own: fallback waits here until the session it ends is whole
	// (TestFixedSessionOnADeadStreamEnds).
	s.falling <- struct{}{}
	s.c = pathswitch.Client(s.first, PathRelayed, cfg)
	s.epoch = s.c.Epoch()
	s.nc = newPSConn(s.c, addrs)
	s.done = s.nc.ended()
	if d == nil {
		s.first.end.set(func(err error) {
			if errors.Is(err, io.EOF) {
				s.nc.lose()
			}
		})
	}
	if d != nil {
		s.nc.meter = new(meters)
	}
	s.dg = &sessionDatagrams{c: s.c}
	<-s.falling
	return s
}

// Datagrams is the session's direct datagrams, for a datagram service's
// association (dgram.Client.SetDirect).
func (s *DirectSession) Datagrams() dgram.Direct { return s.dg }

// SessionDatagrams is the session's datagrams with no association over them
// (send/peer).
func (s *DirectSession) SessionDatagrams() *SessionDatagrams { return datagramsOf(s.dg, true) }

// Conn is the net.Conn the session's TLS runs on.
func (s *DirectSession) Conn() net.Conn { return s.nc }

// Done is closed once the session is over.
func (s *DirectSession) Done() <-chan struct{} { return s.done }

// Path is the session's current path.
func (s *DirectSession) Path() string { return s.c.Path() }

// Run takes the session's TLS state (the token's key) and moves the
// session to a direct path toward agent (its machine name machine, its
// service service) when one can be punched, back to the relay when it
// dies, and to a direct one again after the pair's backoff; on gets each
// change; mode DirectOn sends this machine's public, mapped and interface
// addresses. It returns at once.
func (s *DirectSession) Run(cs tls.ConnectionState, agent, machine, service string, mode DirectMode, on func(PathEvent)) error {
	key, err := sessionKey(cs)
	if err != nil {
		return err
	}
	pair := s.d.pair(agent, machine) // d.mu not under s.mu: Move's token callback takes s.mu under the path layer's lock (moving)
	s.mu.Lock()
	s.key, s.service, s.mode, s.on = key, service, mode, on
	s.pair = pair
	s.mu.Unlock()
	s.d.pickStart(s.enter(pair))
	go s.loop(s.c.Written())
	return nil
}

func (s *DirectSession) emit(e PathEvent) {
	s.d.cfg.paths.on(e)
	if s.on != nil {
		s.on(e)
	}
}

// loop tries a direct path while the session and its client last. The
// first punch runs at once, beside the agent's handshake (link spec
// DirectPath.tla Early); a move waits until the agent acknowledged the
// bytes below proof (the client's handshake): the agent takes a move only
// once its own handshake ended (the token's key), and a move leaves the
// bytes not yet sent to the new stream, so a move before stalled the
// session until the agent's TLS bound (link spec DirectPath.tla Proof;
// TestDirectSessionOpenedAfterThePairIsDirect).
func (s *DirectSession) loop(proof uint64) {
	defer func() {
		s.d.mu.Lock()
		delete(s.d.sessions, s)
		s.d.mu.Unlock()
		s.d.left(s.pairNow())
	}()
	proved := make(chan struct{})
	go func() {
		s.c.WaitAcked(proof, e2eeHeaderTimeout) // past it the agent's handshake failed: the session ends
		close(proved)
	}()
	for {
		// A closed client punches no more (its socket is gone), and the
		// punch its Close ended says nothing of the path: a session that
		// outlived its client's Close (a clean end's Done comes a detach
		// bound later) punched again at its backoff, found no exchange
		// and reported the relay as withholding it.
		if s.d.punching.Err() != nil {
			return
		}
		reason, n := s.tryDirect(proved)
		if s.d.punching.Err() != nil {
			return
		}
		if reason != "" && reason != "backoff" && !s.ended() {
			s.emit(PathEvent{Path: PathRelayed, Reason: reason, NAT: s.pairNow().natOf(), Attempts: n})
		}
		p := s.pairNow()
		p.mu.Lock()
		wait := max(time.Until(s.d.due(p)), 0) // a past (or no) backoff: try again, never wait for a move that will not come (a try that found the death before its notice: TestDirectPairDeathBacksOffWhateverItsNoticeOrder)
		p.mu.Unlock()
		if s.c.Path() != PathRelayed {
			wait = -1 // until the direct path dies
		}
		var timer <-chan time.Time
		if wait >= 0 {
			timer = time.After(max(wait, time.Second))
		}
		for asleep := true; asleep; {
			select {
			case <-s.c.Done():
				return
			case <-s.d.punching.Done():
				return
			case <-s.moved:
				asleep = false
			case <-s.changed: // left from before the session moved: its direct path stays (spec/PunchAgain.tla DirectStays)
				asleep = s.c.Path() != PathRelayed
			case <-timer:
				asleep = false
			}
		}
	}
}

// tryDirect moves the session onto the pair's direct connection, punched
// first when there is none, once proved is closed (the agent acknowledged
// the client's handshake); "" when it moved, else why not, and the
// attempts its punch round made (0: none).
func (s *DirectSession) tryDirect(proved <-chan struct{}) (string, int) {
	p := s.pairNow()
	if p.pk.faster.Load() {
		return "backoff", 0 // on the relay route by the path choice (pathpick.go), until it retries direct
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var st peerlink.Session
	attempts := 0
	var answered *quic.Conn // the connection that acknowledged in this try
	for punched := false; ; {
		s.noticeDeath(p)
		if p.q == nil {
			if punched || time.Now().Before(s.d.due(p)) {
				return "backoff", 0
			}
			punched = true
			p.punched = time.Now()
			if n := p.changes.Load(); n != p.seen {
				p.seen, p.fails, p.young = n, 0, 0 // the network's first round: its failure waits the first backoff
			}
			if p.unhear != nil {
				p.unhear()
				p.unhear = nil
			}
			var reason string
			reason, attempts = s.punchRound(p)
			if reason == "" || reason == ReasonNoAnswer {
				s.watchAgent(p) // it answered: its word can make the next round, or end the path this one made
			}
			if reason != "" {
				p.unproved()
				s.d.hear(p)
				return reason, attempts
			}
			p.fails, p.next = 0, time.Time{}
			answered = p.q // its handshake just passed, both ways
		} else if time.Now().Before(p.next) {
			return "backoff", 0 // a move onto it failed (unproved)
		}
		select {
		case <-proved:
		default: // the pair's other sessions do not wait for this one's proof
			p.mu.Unlock()
			select {
			case <-proved:
			case <-s.c.Done():
				p.mu.Lock()
				return "backoff", attempts // ended: nothing to report
			}
			answered = nil // that may have taken long
			p.mu.Lock()
			continue // the connection may have died meanwhile
		}
		if after := s.holds(); after != nil {
			q, since := p.q, time.Now()
			p.mu.Unlock()
			s.hold(q, since, moveHold, after)
			if left := s.d.remaining(); left >= 0 && left <= moveLeft {
				s.hold(q, since, 2*moveHold, nil)
			}
			p.mu.Lock()
			continue // as above
		}
		if s.anothers(p) && s.toHolder(p) {
			return "backoff", attempts // the next try is on the holder's pair
		}
		// A connection may look alive and carry nothing: its peer started
		// again at the same address, or its packets go one way. A move onto
		// it stalls the session until the connection's watch ends it, so it
		// first has to acknowledge something sent now. One punched in this
		// try has: asking again is two round trips more before the move.
		if q := p.q; q != answered {
			p.mu.Unlock() // nor do they wait for its answer
			ok := answers(q)
			p.mu.Lock()
			if ok {
				answered = q
			} else if p.q == q && !s.d.ended(q) {
				p.unproved()
				return ReasonNoAnswer, attempts
			}
			continue // as above
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel() // at most two opens
		var err error
		if st, err = s.d.node.Open(ctx, p.key, nil); err == nil {
			break
		}
		// The connection died during this try, or just before it: quic-go
		// ends a dying connection's streams (this session's fallback)
		// before its context, so the death is noticed once that ends,
		// within the open's bound; then this try punches, a death being
		// what the punch is for, not a refusal (no "no_answer": no
		// candidate was asked; TestDirectOpenOnADyingConnectionRepunches).
		select {
		case <-p.q.Context().Done():
		case <-ctx.Done():
		case <-s.c.Done():
		}
		if s.noticeDeath(p); p.q != nil {
			return ReasonNoAnswer, attempts
		}
	}
	peer, _ := netip.ParseAddrPort(p.q.RemoteAddr().String())
	path, n := p.own.path(peer), &s.d.directN
	if path == PathPunched {
		n = &s.d.punchedN
	}
	tc := &tokenCheck{pathStream: pathStream{Conn: st, sent: &n.sent, recv: &n.recv, turns: newTurns()}, ready: make(chan struct{})}
	s.pickHold(p, peer)
	heard := new(atomic.Bool)
	q := p.q
	tc.ok = func() {
		if i := s.first.told.instance(); !i.IsZero() {
			p.serves.Store(&servedBy{q: q, instance: i})
		}
		s.dg.traceBind("BindC")
		heard.Store(true)
		s.dg.bound(tc) // the agent attached before its token: datagrams go direct from now on
		s.directOnce.Do(func() { close(s.direct) })
		s.emit(PathEvent{Path: path, Peer: peer, NAT: p.natOf(), Attempts: attempts})
	}
	qk := p.qk
	if q, ok := st.(*quiclink.Session); ok {
		s.dg.take(tc, q, heard.Load) // its agent's token checked: bound by both
	}
	if _, err := s.c.Move(tc, path, func(e uint64) []byte {
		tc.want = pathToken(s.key, roleServer, e, qk)
		close(tc.ready)
		s.moving(e, heard)
		return pathToken(s.key, roleClient, e, qk)
	}); err != nil {
		return ReasonNoAnswer, attempts
	}
	return "", attempts
}

// moveHold bounds, in round trips of the direct path, how long a session's
// first move waits for the bytes on their way over the relay
// (NF1Route.MoveAfter). Lost by the move, they cost one to ask for them again
// and about two while the new path's sending speeds up, so with 3 a chunk
// that packet loss made late was lost just before it was whole. 6 is about
// what the direct path comes up sooner by than one whose control session
// opens its own relay connection, so on a relay too slow for the chunk the
// session still moves no later than that
// (TestFirstBytesNoLaterForTheMove).
const moveHold = 6

// moveLeft is a rest of a transfer that ends sooner where it is than a move
// lets it: a new connection's window, 32 packets that double each round
// trip, has carried this much after six. The first move waits up to twice
// moveHold for such a transfer's end (TestSmallShareEndsWhereItIs).
const moveLeft = 2 << 20

// holds takes what holds the session's first move, once: nil for none.
func (s *DirectSession) holds() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	after := s.moveAfter
	s.moveAfter = nil
	return after
}

// hold waits for over, the session's end, or trips round trips of q since
// since. A path of more than 200 ms has no round trip measured right after
// its handshake (its first packet was sent again, and quic-go says 100 ms),
// so the bound is asked for again when it is reached.
func (s *DirectSession) hold(q *quic.Conn, since time.Time, trips time.Duration, over <-chan struct{}) {
	for {
		d := time.Until(since.Add(trips * q.ConnectionStats().SmoothedRTT))
		if d <= 0 {
			return
		}
		select {
		case <-over:
			return
		case <-s.c.Done():
			return
		case <-time.After(d):
		}
	}
}

// noticeDeath drops p's connection once it died; p.mu held. The next
// punch is due at once, netRepunch after the last at the soonest (an agent
// whose address changed is direct again within the fallback and one
// exchange: TestDirectAgentRebindDirectAgain), and its failure waits the
// first backoff: a pair that had a path can have one. The second connection
// in a row that died within pathLasts of its punch waits the first backoff
// from there, and each later one a backoff that grows, from its death: one
// that keeps dying costs its sessions a stall each time (a NAT that ends a
// mapping each minute did, each minute). A network change known since the
// punch starts the count anew
// (spec/PunchAgain.tla GiveUp, Regain, FlapBounded). It is noticed on a try
// rather than on the death's notice, which a try may outrun, and again after
// a try's open fails, which the death may outrun
// (TestDirectPairDeathBacksOffWhateverItsNoticeOrder: a starved machine
// saw the open fail on a connection not yet dead at the try's start).
func (s *DirectSession) noticeDeath(p *directPair) {
	if p.q != nil && s.d.ended(p.q) {
		wait := min(s.d.netRepunch, s.d.repunch)
		p.fails = 0
		if time.Since(p.punched) >= pathLasts || p.changes.Load() != p.seen {
			p.young = 0
		} else if p.young++; p.young > 1 {
			wait, p.fails = s.d.repunch, 1
		}
		p.q, p.next = nil, p.punched.Add(wait) // sooner when a network change ended it (due)
		if n := p.young - 2; n > 0 {
			p.next = time.Now().Add(directBackoff[min(n, len(directBackoff))-1])
		}
		p.live.Store(nil)
	}
}

// unproved counts a move onto p's connection that the agent did not prove, or
// that was not tried as the connection did not answer, as a failed round: the
// connection may serve the pair's other sessions, but the next move waits;
// p.mu held.
func (p *directPair) unproved() {
	p.fails++
	p.next = time.Now().Add(directBackoff[min(p.fails, len(directBackoff))-1])
}

// moving makes the stream of epoch e (heard once its peer answered) the
// session's, from Move's token callback: before the stream runs, so its
// end, however soon, is judged by it (fallback), never by the stream
// before it.
func (s *DirectSession) moving(e uint64, heard *atomic.Bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e > s.epoch {
		if s.heard.Load() {
			s.lostAt = time.Time{} // the stream before was answered: the loss before it is over
		}
		s.epoch, s.heard = e, heard
	}
}

// exchange is one control exchange up to the agent's offer: what the punch
// it is for goes on from (punch), and ends.
type exchange struct {
	ctx       context.Context // bounded by directControlBound from its start
	cancel    context.CancelFunc
	tc        *tls.Conn
	stop      func() bool // ctx no longer closes tc's connection
	enc       *json.Encoder
	r         *bufio.Reader
	tag       []byte
	mine      []netip.AddrPort // the candidates that went with the request (none: they follow the offer)
	out       directCandidates
	learned   chan netip.AddrPort // with mine: the agent's probes' sources
	stopLearn func()
	sent      time.Time // the request
	rtt       time.Duration
	offer     directOffer
	ok        bool // the offer came; false: withheld
}

// exchange runs attempt n's control exchange toward p for service, on the
// control session control returns, until its offer or its bound. The
// request to the offer is the relay's round trip.
// Early candidates (link spec/DirectPath.tla Early): on a round's first
// attempt this end's known ones go with the request, so the agent probes
// them as soon as it sent its offer and both ends punch at once; the slow
// ones (the fresh address check, the port mapping) follow as they come. An
// agent before it reads the line after its offer, as before. A retry keeps
// the line after the offer: it may ask for a birthday spray, which needs
// the offer's EDM.
func (d *DirectClient) exchange(ctx context.Context, p *directPair, service string, n int, control func(context.Context) (*tls.Conn, error)) *exchange {
	x := &exchange{}
	x.ctx, x.cancel = context.WithTimeout(ctx, directControlBound)
	tc, err := control(x.ctx)
	if err != nil {
		return x
	}
	x.tc = tc
	x.stop = context.AfterFunc(x.ctx, func() { _ = tc.NetConn().Close() })
	x.enc, x.r = json.NewEncoder(tc), bufio.NewReader(io.LimitReader(tc, 8<<10))
	x.tag = probeTag(tc)
	if n == 1 {
		x.mine = d.early()
	}
	x.out = directCandidates{EDM: d.ep.edmOf()}
	if len(x.mine) > 0 {
		x.out.Candidates = addrStrings(x.mine)
		x.learned, x.stopLearn = d.ep.listen(x.tag) // listening before the candidates go
	}
	x.sent = time.Now()
	if x.enc.Encode(directRequest{Service: service}) != nil || len(x.mine) > 0 && x.enc.Encode(x.out) != nil ||
		readJSONLine(x.r, &x.offer) != nil {
		return x
	}
	x.rtt = time.Since(x.sent)
	x.ok = true
	return x
}

// end ends the exchange; its close goes on in the background: it waits
// for the relay (its data connection's drain, up to 5 s on a relay that
// does not answer), and the session whose punch won moves now
// (spec/PunchRound.tla MovesAtWin, mutant close-before-move).
func (x *exchange) end() {
	if x.stopLearn != nil {
		x.stopLearn()
	}
	if x.tc != nil {
		x.stop()
		go x.tc.Close() //nolint:errcheck
	}
	x.cancel()
}

// takeExchange is attempt n's exchange: on the pair's early control session
// (NF1Early) when it has one and an offer comes on it, else on one of its
// own (spec/PunchRound.tla EarlyFails, Again: an early control session that
// failed says nothing of the path); p.mu held. The session that punches is
// up: nothing is asked, and no candidate leaves, before (AsksForASession).
func (s *DirectSession) takeExchange(p *directPair, n int, tr roundTrace) *exchange {
	e := p.early.Swap(nil)
	tr.start(n, e != nil)
	if e != nil {
		x := s.d.exchange(e.ctx, p, s.service, n, e.wait)
		cancel := x.cancel
		x.cancel = func() { cancel(); e.Drop() }
		if x.ok {
			return x
		}
		x.end()
		tr.again()
	}
	return s.d.exchange(s.d.punching, p, s.service, n, func(ctx context.Context) (*tls.Conn, error) {
		// with the process that holds the session, once it is told
		// (another takes no move of it): none yet, with the relay's pick
		return s.d.control(relaydial.WithInstance(ctx, s.first.told.instance()), p)
	})
}

// punch takes one control exchange and runs the punch it starts, attempt n
// of its round; p.mu held. The client dials half of the exchange's round
// trip after its sync (its candidates).
func (s *DirectSession) punch(p *directPair, n int, tr roundTrace) (reason string) {
	acct := punchAttempt{n: n}
	gaveUp := false
	defer func() {
		if gaveUp {
			tr.giveUp()
		} else {
			tr.result(reason)
		}
		if f := s.d.attempted; f != nil {
			acct.reason = reason
			f(acct)
		}
	}()
	s.d.cfg.paths.attempt()
	p.hopeless = false
	nat := natPair(s.d.ep.edmOf(), nil) // the agent's unknown until its offer
	p.nat.Store(&nat)
	x := s.takeExchange(p, n, tr)
	defer x.end()
	if !x.ok {
		return ReasonWithheld
	}
	ctx, tc, enc, r, tag, offer, mine, out, learned := x.ctx, x.tc, x.enc, x.r, x.tag, x.offer, x.mine, x.out, x.learned
	acct.rtt = x.rtt
	nat = natPair(s.d.ep.edmOf(), offer.EDM)
	p.nat.Store(&nat)
	if offer.Error != "" {
		return offer.Error
	}
	if p.routeOf() == "" && agentservices.ValidLabel(offer.Agent) {
		r := p.machine + "." + offer.Agent // the session's machine (the control TLS checked it) and its agent
		p.route.Store(&r)
	}
	theirs, err := s.d.ep.candidates(offer.Candidates)
	if err != nil {
		return ReasonNoQAD
	}
	last := theirs // and the agent's last answer from its relay, which comes again behind the offer
	if a, err := s.d.ep.candidate(offer.Reflexive); err == nil {
		last = append(slices.Clone(theirs), a)
	}
	if n > 1 && s.hopeless(p, offer.EDM, last) {
		// The attempt before tried the addresses, and an agent just started
		// knows its NAT's kind only by this offer: no 5 s more of the same.
		s.d.cfg.paths.offers()
		s.d.cfg.paths.offered(s.d.ep.known(s.d.known.Load()), last, s.d.ep.edmOf(), offer.EDM)
		gaveUp = true
		return ReasonNoAnswer
	}
	s.d.cfg.paths.offers()
	defer func() { // what this end offered by the attempt's end, its slow ones too
		s.d.cfg.paths.offered(s.d.ep.known(s.d.known.Load()), theirs, s.d.ep.edmOf(), offer.EDM)
	}()
	// Trickle: the candidates known now go at once, the slow ones (this
	// end's address check, its port mapping) follow as they come; the
	// agent's later ones join the punch as learned candidates.
	slow := []func() []netip.AddrPort{func() []netip.AddrPort { return s.d.reflexive(ctx, offer.QAD) }, s.d.ep.mappedSource}
	var late <-chan []netip.AddrPort
	var aux *auxSet
	synced := x.sent // the early candidates went with the request
	if len(mine) > 0 {
		late = trickle(slow...)
	} else {
		if mine, late = s.d.ep.gather(slow...); len(mine) == 0 {
			return ReasonNoQAD
		}
		out.Candidates = addrStrings(mine)
		// A birthday spray (direct_birthday.go): only on a retry, which
		// follows an attempt that ended no_answer, only when exactly one
		// end is hard, at most once per pair per birthdayEvery.
		if n > 1 {
			out.Spray = sprayRole(out.EDM, offer.EDM)
		}
		if out.Spray != "" && !s.d.sprays.take(p.peer(), time.Now()) {
			out.Spray = ""
		}
		if out.Spray == sprayClientHard {
			if aux, err = s.d.sprayAux(p.peer(), offer.Reflexive, tag); err != nil {
				out.Spray = ""
			}
		}
		if out.Spray != "" {
			out.Reflexive = s.d.ep.reflexiveOf()
		}
		// Listening before the client's candidates go: the agent probes
		// them as soon as it reads them.
		var stopLearn func()
		learned, stopLearn = s.d.ep.listen(tag)
		defer stopLearn()
		if enc.Encode(out) != nil {
			if aux != nil {
				aux.closeOthers(nil)
				aux.tr.end()
			}
			return ReasonWithheld
		}
		synced = time.Now()
	}
	p.tag = tag
	tr.sync(acct.rtt)
	auxReady := make(chan struct{})
	var auxOnce sync.Once
	p.own.reset()
	p.offered.reset()
	p.offered.add(theirs)
	go func() {
		s.d.ep.sendLate(tc, mine, late)
		if !s.d.ep.private.Load() {
			return
		}
		for _, a := range p.offered.all() { // the punch began before the relay's answer said that these count (aimOrg)
			select {
			case learned <- a:
			default:
			}
		}
	}()
	if own, err := s.d.ep.candidates(offer.Own); err == nil {
		p.own.add(own)
	}
	go s.d.ep.readLate(r, &p.own, func(a netip.AddrPort) {
		s.d.cfg.paths.peerOffered(a)
		p.offered.add([]netip.AddrPort{a})
		select {
		case learned <- a:
		default:
		}
	}, func() { auxOnce.Do(func() { close(auxReady) }) })
	if !slices.Equal(p.cands, theirs) {
		p.pk.changed.Store(true)
	}
	p.cands = theirs
	p.refused.Store(false)
	if p.nf1 != nil {
		p.sni = nf1SNI(s.key)
	}
	if out.Spray != "" {
		s.d.cfg.paths.guessed()
	}
	acct.wait = syncWait(ctx, acct.rtt, synced)
	acct.sinceSync = time.Since(synced)
	tr.dial(acct.rtt, acct.wait, acct.sinceSync)
	var q *quic.Conn
	switch out.Spray {
	case sprayClientHard:
		q, err = s.d.sprayPair(ctx, p, aux)
	case sprayAgentHard:
		q, err = s.d.sprayToPair(ctx, p, offer.Reflexive, learned, auxReady, tag)
	default:
		q, err = s.d.dialPair(ctx, p, learned)
	}
	if err != nil {
		if p.refused.Load() {
			return ReasonRefusedCert
		}
		s.hopeless(p, offer.EDM, p.offered.all())
		return ReasonNoAnswer
	}
	p.q = q
	peer, _ := netip.ParseAddrPort(q.RemoteAddr().String())
	src, _ := s.d.source(peer)
	p.live.Store(&livePath{q: q, peer: peer, src: src})
	s.d.cfg.paths.directQUIC(q)
	return ""
}

// dial is the Node's: the pair's last punch's connection (dialPair made
// it), or none.
func (d *DirectClient) dial(_ context.Context, peer string, _ *quic.Config) (*quic.Conn, error) {
	d.mu.Lock()
	p := d.pairs[peer]
	d.mu.Unlock()
	if p == nil || p.q == nil || connEnded(p.q) {
		return nil, errors.New("direct path: no punched connection")
	}
	return p.q, nil
}

func connEnded(q *quic.Conn) bool { return q.Context().Err() != nil }

// dialPair punches p's candidates and the agent's probes' sources on the
// endpoint (punch, 5 s) and keeps the connection's exporter for the
// tokens.
func (d *DirectClient) dialPair(ctx context.Context, p *directPair, learned <-chan netip.AddrPort) (*quic.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, d.punchBound)
	defer cancel()
	q, err := d.ep.punch(ctx, p.peer(), p.nf1 == nil, p.cands, learned, d.punchTLS(p), d.node.QUICConfig())
	if err != nil {
		return nil, err
	}
	qk, err := quicKey(q)
	if err != nil {
		_ = q.CloseWithError(quiclink.CodeDone, "no exporter")
		return nil, err
	}
	p.qk = qk
	return q, nil
}

// punchTLS is a direct connection's TLS at the client: this machine's
// certificate, and the answer's checked as the organisation's machine the
// session named (BIND:direct.cert, BIND:direct.name) whatever the address
// it came from (the relay chose it).
func (d *DirectClient) punchTLS(p *directPair) *tls.Config {
	if p.nf1 != nil {
		return d.nf1PunchTLS(p)
	}
	return &tls.Config{
		MinVersion:           tls.VersionTLS13,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return d.cfg.Machine.Certificate() },
		InsecureSkipVerify:   true, // #nosec G402 -- VerifyConnection checks the organisation's chain and the name
		VerifyConnection: func(cs tls.ConnectionState) error {
			if _, err := d.cfg.Machine.CheckServer(cs.PeerCertificates, p.machine, time.Now()); err != nil {
				p.refused.Store(true)
				return errors.Join(errDirectRefused, err)
			}
			return nil
		},
	}
}

// controlTLS is the control session's TLS: organisation mode, as any
// session to machine, bound to agent's reserved service (service_alpn.go).
func (d *DirectClient) controlTLS(agent, machine string) *tls.Config {
	cfg := d.punchTLS(&directPair{machine: machine})
	BindServiceTLS(cfg, MachineALPN(agent, DirectServiceName))
	return cfg
}

// groupControlTries bounds a group dial's first exchange's opens: one per
// instance exclude can name, and a few more for instances that end the
// stream without a certificate (their service takes no direct path).
// ponytail: past MaxExclude+1 instances later picks are random (bounded
// by directControlBound); an instance-pinned open would end that.
const groupControlTries = dataplane.MaxExclude + 4

// control opens p's control exchange, its TLS up: to the reserved service
// of p's route, or, for a group dial's pair that knows none yet, on the
// group dial's own route (directControlMark first), each certificate of
// another machine than the session's refused and excluded from the next
// open (BIND:direct.name: the relay picks, it never chooses who answers).
func (d *DirectClient) control(ctx context.Context, p *directPair) (*tls.Conn, error) {
	if p.nf1 != nil {
		return nf1Control(ctx, p.nf1)
	}
	if r := p.routeOf(); r != "" {
		return d.handshake(ctx, func() (net.Conn, error) { return d.cfg.Relayed(ctx, r) }, d.controlTLS(r, p.machine))
	}
	proto, _, ok := dialledName(p.group)
	if !ok || d.cfg.RelayedGroup == nil {
		return nil, errors.New("direct path: no route to the session's agent")
	}
	var exclude []string
	err := errors.New("direct path: no instance answered as the session's machine")
	for range groupControlTries {
		var other string
		cfg := &tls.Config{
			MinVersion:           tls.VersionTLS13,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return d.cfg.Machine.Certificate() },
			InsecureSkipVerify:   true, // #nosec G402 -- VerifyConnection checks the organisation's chain and the session's machine
			VerifyConnection: func(cs tls.ConnectionState) error {
				_, err := d.cfg.Machine.CheckServer(cs.PeerCertificates, p.machine, time.Now())
				if err != nil && len(cs.PeerCertificates) > 0 {
					other = cs.PeerCertificates[0].Subject.CommonName
				}
				return err
			},
		}
		BindServiceTLS(cfg, proto)
		tc, herr := d.handshake(ctx, func() (net.Conn, error) {
			raw, err := d.cfg.RelayedGroup(ctx, p.group, exclude)
			if err == nil {
				if _, err = raw.Write([]byte{directControlMark}); err != nil {
					_ = raw.Close()
				}
			}
			return raw, err
		}, cfg)
		if herr == nil {
			return tc, nil
		}
		if errors.Is(herr, errNoOpen) || ctx.Err() != nil {
			return nil, herr
		}
		if other != "" && !slices.Contains(exclude, other) && len(exclude) < dataplane.MaxExclude {
			exclude = append(exclude, other)
		}
	}
	return nil, err
}

// errNoOpen: the relay did not open the exchange's session.
var errNoOpen = errors.New("direct path: the relay opened no control session")

// handshake opens a session with open and runs cfg's TLS on it within ctx.
func (d *DirectClient) handshake(ctx context.Context, open func() (net.Conn, error), cfg *tls.Config) (*tls.Conn, error) {
	raw, err := open()
	if err != nil {
		return nil, errors.Join(errNoOpen, err)
	}
	tc := tls.Client(raw, cfg)
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return tc, nil
}

// fallback is the path layer's OnStreamEnd: the current stream died (err);
// a relayed re-attach takes the session until the detach bound.
func (s *DirectSession) fallback(epoch uint64, err error) {
	s.falling <- struct{}{}
	defer func() { <-s.falling }()
	if s.movedSince(epoch) {
		return
	}
	if a, ok := errors.AsType[*link.Abort](err); ok && (a.Code == revokedAbort.Code || a.Code == endedAbort.Code) {
		// the agent ended the session at its admission's end and said why
		// on the stream's reset (psConn.AbortWith): the session's end, not
		// a lost path, so nothing re-attaches
		s.endedBy(err)
		return
	}
	s.mu.Lock()
	key, pair, last, heard := s.key, s.pair, s.moveAt, s.heard.Load()
	// a loss starts here unless the ended stream was refused unanswered
	// (however late its reset came: TestDirectSessionSlowRefusalsEnd)
	if s.lostAt.IsZero() || epoch == s.epoch && s.heard.Load() {
		s.lostAt = time.Now()
	}
	lost := s.lostAt
	s.mu.Unlock()
	if a, ok := errors.AsType[*link.Abort](err); ok && last.IsZero() && targetDown(a) {
		// the agent reached no target for the session and dropped it: no
		// re-attach finds it (TestDirectTargetDownEndsTheSession)
		s.endedBy(err)
		return
	}
	if key == nil {
		// before Run, or a session that never moves (FixedSession): no
		// token to re-attach with, so the session ends with its stream
		// now, not at the detach bound
		// (TestDirectSessionStreamEndBeforeRunEnds), and Err is how the
		// stream ended (a relay's reason for cutting it)
		s.endedBy(s.lastWord(err))
		return
	}
	if s.anon { // direct only: never re-attached relayed (nf1-anon section 2; the relay cuts one anyway)
		s.directRequired()
		return
	}
	// A stream reset again at once (an agent that no longer holds the
	// session resets its re-attach) gets at most one re-attach a second,
	// and none once no stream was answered for the detach bound: the
	// session ends, as an agent's would with no stream.
	if time.Since(lost) >= s.d.detach {
		s.c.Abort()
		return
	}
	// The refusal may come during that second: the agent answers the stream
	// that this one replaced, too.
	for second := time.After(time.Second - time.Since(last)); second != nil && !s.isGone(); {
		select {
		case <-s.c.Done():
			return
		case <-second:
			second = nil
		case <-s.refused:
		}
	}
	if s.movedSince(epoch) {
		return
	}
	if s.isGone() {
		s.endedBy(ErrSessionForgotten)
		return
	}
	reason := ReasonRelayLost
	if s.c.Path() != PathRelayed {
		reason = ReasonDirectLost
		if !heard {
			// never announced (no agent's token): a refused move, not a
			// lost path (TestDirectUnprovedMoveIsRefusedNotLost)
			reason = ReasonRefusedToken
			pair.mu.Lock()
			pair.unproved()
			pair.mu.Unlock()
			if s.toHolder(pair) {
				pair = s.pairNow()
			}
		}
	}
	var gone time.Time // the relay's first "gone" of those in a row
	for {
		select {
		case <-s.c.Done():
			return
		default:
		}
		err := s.moveRelayed(pair, key, reason)
		if !errors.Is(err, errNoRelayed) {
			return
		}
		if !holderGone(err) {
			gone = time.Time{}
		} else if gone.IsZero() {
			gone = time.Now()
		} else if time.Since(gone) >= holderGrace {
			s.endedBy(ErrHolderGone)
			return
		}
		select {
		case <-s.c.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// ErrHolderGone ends a session whose path was lost while the relay said,
// for three seconds, that the process serving it has no connection there: it
// exited, or it restarted. It is the relay's word, unlike
// ErrSessionForgotten: a relay that lies ends a session it could as well
// have cut, and gets no other process to take it.
var ErrHolderGone = errors.New("the relay says that the process serving this session is gone")

// holderGrace is how long the relay's "gone" is asked again before it ends
// the session: a process that finishes its sessions dials a relay it lost
// again within it (drainHold, holdRedialMax). relay-core spec/Takeover.tla
// GiveUp, mutants gone-final and gone-stalls.
const holderGrace = 3 * time.Second

// holderGone: err is the relay's answer that no connection of the process
// a re-attach names is there.
func holderGone(err error) bool {
	a, ok := errors.AsType[*link.Abort](err)
	if !ok || !a.Refused {
		return false
	}
	reason, _ := dataplane.AbortReason(a)
	return reason == relayv1.ErrorReason_ERROR_REASON_INSTANCE_GONE
}

// targetDown: a is the agent's word that the session's target refused it or
// did not answer (sessionPlan's dial, after the client was admitted).
func targetDown(a *link.Abort) bool {
	reason, _ := dataplane.AbortReason(a)
	return reason == relayv1.ErrorReason_ERROR_REASON_TARGET_REFUSED || reason == relayv1.ErrorReason_ERROR_REASON_TARGET_UNREACHABLE
}

// lastWord is why a session that never moves ended with its one stream,
// err the path layer's word of the stream's end: what the stream's read
// ended with when that is an error of the far end's (the agent's TLS
// alert that refused the session, a reset's reason), else err. The far
// end says its last word and closes: a write then fails beside the read
// of that word, and the path layer reports whichever it took first
// (TestFixedSessionLastWord; pathStream.wordFirst has the write wait for
// the read).
func (s *DirectSession) lastWord(err error) error {
	if e := s.first.end; e != nil {
		if w := e.word(); w != nil && !errors.Is(w, io.EOF) {
			return w
		}
	}
	return err
}

// ErrSessionForgotten ends a session whose serving machine answered a
// re-attach that it holds no such session: its nfltr restarted, or it gave
// the session up. The machine itself said so, not the relay.
var ErrSessionForgotten = errors.New("the serving machine no longer holds this session")

// forgotten takes the agent's refusal of a re-attach (tokenCheck.refused).
// The path layer ends the session on it when the refused stream is still
// the current one. A direct move that replaced that stream meanwhile
// decides first: the session ends once its stream ends unanswered too
// (fallback), and goes on when the agent answers it
// (TestDirectRefusalOfAReplacedStream).
func (s *DirectSession) forgotten() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gone = !s.heard.Load()
	select {
	case s.refused <- struct{}{}:
	default:
	}
}

// isGone: the agent refused a re-attach, and answered no stream since.
func (s *DirectSession) isGone() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gone = s.gone && !s.heard.Load()
	return s.gone
}

// endedBy ends the session at its stream's end err, kept for Err.
func (s *DirectSession) endedBy(err error) {
	if err != nil {
		s.err.CompareAndSwap(nil, &err)
	}
	s.nc.lose()
}

// errNoRelayed: moveRelayed opened no relayed stream (the move was not
// tried).
var errNoRelayed = errors.New("no relayed stream")

// moveRelayed moves the session onto a new relayed stream toward pair (a
// re-attach: an nf1 address's, else one to the reserved service of the
// pair's route), each a fresh TLS with the OPEN and both tokens inside
// (reattachOn), and tells reason: errNoRelayed when no stream opened, else the move's
// error (nil: moved).
func (s *DirectSession) moveRelayed(pair *directPair, key []byte, reason string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	// To the process that holds the session, in one open. A stream that was
	// lost before the agent told its instance names none: the open goes
	// where any open does.
	ctx = relaydial.WithInstance(ctx, s.first.told.instance())
	heard := new(atomic.Bool)
	var st pathswitch.Stream
	var tok func(uint64) []byte
	err := errNoOpen // no route: a group dial before its first exchange; the detach bound ends the session
	if pair.nf1 != nil {
		st, tok, err = s.d.nf1Reattach(ctx, pair, key, heard, s.forgotten)
	} else if r := pair.routeOf(); r != "" {
		st, tok, err = s.d.orgReattach(ctx, r, pair.machine, key, heard, s.forgotten)
	}
	cancel()
	if err != nil {
		return fmt.Errorf("%w: %w", errNoRelayed, err)
	}
	if _, err := s.c.Move(st, PathRelayed, func(e uint64) []byte { s.moving(e, heard); return tok(e) }); err != nil {
		return err
	}
	s.mu.Lock()
	s.moveAt = time.Now()
	s.mu.Unlock()
	if reason == ReasonRelayLost {
		pair.changes.Add(1) // one end's way to the relay was gone and is back, as after a network change
	}
	s.emit(PathEvent{Path: PathRelayed, Reason: reason})
	select {
	case s.moved <- struct{}{}:
	default:
	}
	return nil
}

// orgReattach opens a relayed re-attach of an organisation session (its
// token key key) toward the reserved service of agent route, the
// session's machine machine (direct_once.pv ReattachClient,
// BIND:once.reattach): a fresh TLS 1.3 handshake there, this machine's
// certificate presented and the answer's checked as the session's machine
// (punchTLS), the re-attach named in its transcript (orgReattachALPN).
func (d *DirectClient) orgReattach(ctx context.Context, route, machine string, key []byte, heard *atomic.Bool, refused func()) (pathswitch.Stream, func(uint64) []byte, error) {
	raw, err := d.cfg.Relayed(ctx, route)
	if err != nil {
		return nil, nil, err
	}
	cfg := d.punchTLS(&directPair{machine: machine}) // the session's machine's certificate, checked again
	BindServiceTLS(cfg, orgReattachALPN)
	return d.reattachOn(ctx, raw, cfg, key, heard, refused)
}

// reattachOn runs a relayed re-attach's fresh TLS (cfg) on raw, its new
// stream, never the session's TLS continued (its key with a restarted
// record counter: a nonce reuse). The OPEN's token and the agent's, which
// the stream must start with before any frame is taken (tokenCheck:
// BIND:once.channel), are over that handshake's own exporter; heard is
// set by the agent's token, refused runs when the agent refuses the
// re-attach instead (cfg checked that it is the session's). No frame, OPEN,
// token or refusal of a re-attach is outside this TLS.
func (d *DirectClient) reattachOn(ctx context.Context, raw net.Conn, cfg *tls.Config, key []byte, heard *atomic.Bool, refused func()) (pathswitch.Stream, func(uint64) []byte, error) {
	tc := tlsend.Client(raw, cfg)
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	err := tc.HandshakeContext(ctx)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	var x []byte
	if err == nil {
		x, err = reattachKey(tc.ConnectionState())
	}
	if err != nil {
		_ = pathStream{Conn: raw}.Reset()
		return nil, nil, err
	}
	chk := &tokenCheck{pathStream: pathStream{Conn: tc, sent: &d.relayedSent, recv: &d.relayedRecv}, ready: make(chan struct{}), ok: func() { heard.Store(true) }, refused: refused}
	return chk, func(e uint64) []byte {
		chk.want = pathToken(key, roleServer, e, x)
		close(chk.ready)
		return pathToken(key, roleClient, e, x)
	}, nil
}

// movedSince: the session moved past the stream of epoch, which ended (a
// fallback before, or a direct move while it waited): that stream's own
// end falls back, if it ends (TestDirectSessionStaleStreamEndMovesNothing).
func (s *DirectSession) movedSince(epoch uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return epoch < s.epoch
}

// tokenCheck is a direct stream at the client: its first bytes must be
// the agent's token for the epoch (BIND:direct.role: the server's, never
// the client's own reflected), else the stream is reset and the session
// falls back.
type tokenCheck struct {
	pathStream
	ready   chan struct{}
	want    []byte
	checked bool
	ok      func()
	// refused, on a relayed re-attach, runs when the agent answers that it
	// holds no such session (nil: such an answer is no token, so the stream
	// is reset).
	refused func()
}

// refusal reports whether b, all that a re-attach's TLS carried before the
// agent ended it cleanly, is the path layer's ABORT (pathswitch.Refuse): an
// agent without the session has no key for a token, so what makes this its
// word is the TLS, whose server is the session's (relay spec/proverif
// direct_once.pv 37, 38, BIND:once.refusal). A cut stream is no refusal
// (tlsend.ErrTruncated), nor is a token that starts with the same byte.
func refusal(b []byte) bool {
	if len(b) < 2 || b[0] != 'X' { // link pathswitch WIRE.md ABORT
		return false
	}
	_, n := binary.Uvarint(b[1:])
	return n == len(b)-1
}

func (t *tokenCheck) Read(p []byte) (int, error) {
	if !t.checked {
		<-t.ready
		got := make([]byte, len(t.want))
		if n, err := io.ReadFull(t.pathStream, got); err != nil {
			if t.refused != nil && err == io.ErrUnexpectedEOF && len(p) >= n && refusal(got[:n]) {
				t.checked = true
				t.refused()
				return copy(p, got[:n]), nil // the path layer ends the session on it
			}
			return 0, err
		}
		if !hmac.Equal(got, t.want) {
			_ = t.Reset() // the fallback reports it: refused_token
			return 0, errDirectRefused
		}
		t.checked = true
		t.ok()
	}
	return t.pathStream.Read(p)
}

// Close ends the client's punches, its direct connections and its socket;
// sessions still on a direct path fall back to the relay or end. Its owner
// closes it once it opens no more sessions.
func (d *DirectClient) Close() error {
	d.stopPunch()
	if m := d.cfg.NetMonitor; m != nil {
		_ = m.Close()
	}
	<-d.watched
	d.mu.Lock()
	picking := d.picking
	d.mu.Unlock()
	if picking != nil {
		<-picking
	}
	if d.ep == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = d.node.Drain(ctx)
	return d.ep.Close()
}
