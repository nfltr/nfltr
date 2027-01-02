// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

// Direct paths: a tcp session moves between the relayed
// path and a QUIC connection straight between its two machines (link
// pathswitch, checked as link spec/DirectPath.tla). This file holds what
// both ends share: the process's UDP socket (DirectEndpoint), QAD, the path
// token and the path streams. direct_server.go is the agent's half,
// direct_client.go the client's.
//
// Layering. Every session that is framed runs pathswitch over per-epoch
// channels, each byte sealed once (relay spec/proverif/direct_once.pv,
// spec/ConfirmedEnd.tla; Start, direct_nf1.go): epoch 0 is the session's own
// end-to-end TLS on the relayed stream, its handshake done first (an
// organisation's: both machines' certificates, the access rule, the audit record,
// the head exchange; a capability address's: framed by ALPN nf1.ALPNFramed, the
// proof first), a direct epoch the QUIC connection (the organisation's
// certificates or the pinned key, both tokens) under QUIC's keys alone, a relayed
// re-attach a fresh TLS handshake to the same machine or key with its OPEN and
// both tokens inside, the tokens over that handshake's exporter. Every
// organisation session is framed so; one that cannot move (direct paths off, no
// socket, another organisation's machine) has the one stream, whose end is its
// end (FixedSession). Which channel an epoch has is this end's own fact (a QUIC
// connection it verified, else a TLS it ran), never a word read from the path
// (BIND:once.plain).

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/pathswitch"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/nfltr/relay/client/internal/relaydial"
	"github.com/nfltr/nfltr/relay/client/internal/relaynames"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/quic-go"
)

// DirectMode is a service's (or a client's) direct-path setting. The
// caller resolves an unset setting (nfltr: on in organisation mode, owner
// 2026-11-16 "direct is always preferred and relay is when direct not
// possible"); this package takes the mode it is given.
type DirectMode string

const (
	// DirectOff: relayed only, never a candidate sent: the one opt-out,
	// which keeps this machine's addresses from its peers.
	DirectOff DirectMode = ""
	// DirectOn: every candidate this machine has: the public (reflexive,
	// QAD) address, a port-mapped one and the interface addresses (host
	// candidates). Only the organisation peer of the control session sees
	// them; the punch keeps a LAN path first.
	DirectOn DirectMode = "on"
	// DirectRelayed: relayed only, as DirectOff, for a capability address
	// whose sessions attach again on the relay when their connection there
	// is lost (nf1.HintResume): no socket is opened and no candidate sent.
	DirectRelayed DirectMode = "relayed"
)

// ParseDirectMode reads a mode: "", "off", "false" (off), "on", "true".
// "public" was removed (2026-11-16): every direct path tries the LAN.
func ParseDirectMode(s string) (DirectMode, error) {
	switch v := strings.ToLower(strings.TrimSpace(s)); v {
	case "", "off", "false":
		return DirectOff, nil
	case "on", "true":
		return DirectOn, nil
	case "public":
		return DirectOff, errors.New(`direct "public" was removed (2026-11-16): want on or off`)
	}
	return DirectOff, fmt.Errorf("direct %q: want on or off", s)
}

// DirectServiceName is the reserved service every agent with a direct
// service serves (organisation mode, the direct services' groups): the
// control sessions that carry candidates, and the relayed re-attaches of a
// session whose direct path died. The design's "_direct" is no valid
// service name on the wire (agentservices.ValidName), hence this one; a
// service of the table may not take it.
const DirectServiceName = "nfltr-direct"

// directControlMark is the first byte of a control exchange on a direct
// service's own route (a group dial's first exchange toward an instance,
// whose agent's name the client does not know yet):
// neither a TLS record (tlsRecordHandshake) nor a path
// frame. The exchange's TLS follows, bound as the route's sessions.
const directControlMark = 'C'

// QADALPN is the relay's address answer (relay-core core/session/qad.go).
const QADALPN = "nfltr-qad/1"

// Path names, as events and status show them.
const (
	PathRelayed = "relayed"
	// PathDirect: the connection runs to an address the agent's machine
	// knows itself (an interface's, or its gateway's port mapping).
	PathDirect = "direct"
	// PathPunched: it runs to an address known only by the relay's word
	// (its address check's answer) or from a probe that crossed one. The
	// two machines prove who they are, never what is between them: a relay
	// that answered both with ports of its own and forwards looks the
	// same, so it is not called direct.
	PathPunched = "punched"
)

// directLiveness: a direct connection is dead after 1.5 s + 3 s of
// silence (link.LivenessFast), then the session falls back to the relay.
const directKeepAlive = 1500 * time.Millisecond

// tlsRecordHandshake is the first byte of a TLS ClientHello: a session
// that starts with it asked for no direct path.
const tlsRecordHandshake = 0x16

// DirectEndpoint is a process's one UDP socket for direct paths: the
// agent link's QUIC connection to the relay (QUICDialer.Transport), QAD
// and the direct connections share it, so the NAT mapping QAD reports is
// the one a punch uses.
type DirectEndpoint struct {
	// pc and tr are the first socket; socket is the one now
	pc    net.PacketConn
	tr    *quic.Transport
	again socketAgain // a dead socket's successor (direct_socket.go)
	// names keeps its relay's looked-up addresses, for the connections of one
	// start: the agent link's (QUICDialer.names) and QAD's
	names *relaynames.Names
	// loopback admits loopback candidates (tests on one machine); else a
	// peer could aim this machine's probes and punches at its own
	// loopback services.
	loopback  bool
	probes    probeWaiters                            // the tagged probes' readers (direct_prflx.go)
	pm        portMap                                 // the gateway's mapping of the socket (direct_portmap.go)
	lan       func(netip.AddrPort) bool               // tests: which candidates are LAN ones (nil: isLAN)
	noHost    bool                                    // tests: no host candidates (the reflexive one only); a list of dev's still counts
	dev       *DeviceNet                              // the device's addresses (WithDeviceNet; nil: the interfaces')
	hosts     []netip.AddrPort                        // tests: the host candidates (nil: the interfaces')
	ifaces    func() ([]net.Addr, error)              // tests: the interfaces' addresses (nil: net.InterfaceAddrs)
	tunnel    func(netip.Prefix) bool                 // tests: which of them are a tunnel's
	source    func(netip.AddrPort) (netip.Addr, bool) // tests: the address this host sends from toward a peer (nil: routeSource)
	inMem     bool                                    // on a test's in-memory network: the socket's own address is the one host candidate
	grace     time.Duration                           // tests: the LAN grace (0: lanGrace)
	took      func(netip.AddrPort)                    // tests: a punch's loop took this dial's result (TestDirectPunchPrefersLAN)
	gateway   func() (net.IP, error)                  // tests: the LAN gateway (nil: discoverGateway, which only init sets)
	natpmp    int                                     // tests: the gateway's NAT-PMP port (0: natpmpPort), a fake gateway's own
	ssdp      int                                     // tests: the gateway's SSDP port (0: ssdpPort, and the SSDP group too), a fake IGD's own
	dialUDP   func(netip.AddrPort) (net.Conn, error)  // tests: a socket connected to a gateway's port (nil: net.DialUDP)
	listenUDP func() (net.PacketConn, error)          // tests: SSDP's socket (nil: a UDP socket)
	bounds    map[string]time.Duration                // tests: a protocol a fake gateway answers (protoPCP, ...) waits this long for each answer, unresent: a bound only against a hang (askBound)
	edm       atomic.Int32                            // its NAT's mapping: edmUnknown, edmEasy, edmHard (direct_birthday.go)
	mappedAt  atomic.Pointer[netip.AddrPort]          // the gateway's last port mapping (ownOf)
	private   atomic.Bool                             // the relay and this socket as it sees it are at private addresses (aimOrg)
	lastQAD   atomic.Pointer[netip.AddrPort]          // its relay's last QAD answer: the spray's target (direct_birthday.go)
	bk        birthdayKnobs                           // tests: the spray's sizes and ports
	sent      targets                                 // the addresses each peer had it send to lately (direct_targets.go)
}

// NewDirectEndpoint opens the socket on an ephemeral port.
func NewDirectEndpoint() (*DirectEndpoint, error) {
	return newDirectEndpoint(nil)
}

// newDirectEndpoint is the endpoint on pc, which it owns; nil: a new UDP
// socket on an ephemeral port.
func newDirectEndpoint(pc net.PacketConn) (*DirectEndpoint, error) {
	var open func(port int) (net.PacketConn, error)
	if pc == nil {
		open = listenUDP
		var err error
		if pc, err = open(0); err != nil {
			return nil, fmt.Errorf("direct paths: udp socket: %w", err)
		}
	}
	return &DirectEndpoint{pc: pc, tr: &quic.Transport{Conn: pc}, names: new(relaynames.Names), again: socketAgain{open: open}}, nil
}

// Transport is the socket's quic.Transport.
func (e *DirectEndpoint) Transport() *quic.Transport { _, tr := e.socket(); return tr }

// Close deletes the port mapping, if any, and closes the socket: the
// Transport, then the UDP socket it was given (a quic.Transport closes only
// a socket it opened itself).
func (e *DirectEndpoint) Close() error {
	e.unmap()
	pc, tr := e.again.end(e)
	err := tr.Close()
	if cerr := pc.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
		err = errors.Join(err, cerr)
	}
	return err
}

// QAD asks the relay at addr (its agent link's UDP port) for this
// socket's address as it sees it: a candidate, never more (the relay's
// word). tc is the relay's TLS (its certificate checked as for the agent
// link).
func (e *DirectEndpoint) QAD(ctx context.Context, addr string, tc *tls.Config) (netip.AddrPort, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	at, err := e.names.Resolve(ctx, addr)
	if err != nil {
		return netip.AddrPort{}, err
	}
	tc = tc.Clone()
	tc.NextProtos = []string{QADALPN}
	q, err := e.Transport().Dial(ctx, net.UDPAddrFromAddrPort(at), tc, &quic.Config{HandshakeIdleTimeout: 3 * time.Second})
	if err != nil {
		if !errors.Is(ctx.Err(), context.Canceled) {
			e.names.Failed(addr, at)
		}
		return netip.AddrPort{}, fmt.Errorf("qad: %w", err)
	}
	defer q.CloseWithError(0, "") //nolint:errcheck
	s, err := q.AcceptUniStream(ctx)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("qad: %w", err)
	}
	b, err := io.ReadAll(io.LimitReader(s, 64))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("qad: %w", err)
	}
	a, err := e.candidate(string(b))
	if err == nil && isPrivate(at.Addr()) && isPrivate(a.Addr()) {
		e.private.Store(true)
	}
	return a, err
}

// gather is this end's candidates, trickled (RFC 8838, spec/DirectPunch.tla
// NoWait): first the host candidates at once (with none, the first slow
// source's answer), late each later slow source's answer as it comes (the
// relay's address check, up to 3 s; the port mapping, up to 500 ms), closed
// once every source ended. first is empty only when every source ended with
// none; it leaves room for one candidate per slow source within
// MaxCandidates.
func (e *DirectEndpoint) gather(slow ...func() []netip.AddrPort) (first []netip.AddrPort, late <-chan []netip.AddrPort) {
	ch := trickle(slow...)
	// Room kept for the slow ones, which once led the list: a machine
	// with many interface addresses still sends its reflexive one.
	first = e.hostCandidates()
	first = first[:min(len(first), quiclink.MaxCandidates-len(slow))]
	for len(first) == 0 {
		a, ok := <-ch
		if !ok {
			break
		}
		first = a
	}
	return compactCandidates(first), ch
}

// trickle runs the slow sources at once: each one's answer as it comes,
// closed once every source ended.
func trickle(slow ...func() []netip.AddrPort) chan []netip.AddrPort {
	ch := make(chan []netip.AddrPort, len(slow))
	var wg sync.WaitGroup
	for _, f := range slow {
		wg.Go(func() {
			if a := f(); len(a) > 0 {
				ch <- a
			}
		})
	}
	go func() { wg.Wait(); close(ch) }()
	return ch
}

// mappedSource is the port mapping as a slow source of gather.
func (e *DirectEndpoint) mappedSource() []netip.AddrPort {
	if a := <-e.mapping(); a.IsValid() {
		e.mappedAt.Store(&a)
		return []netip.AddrPort{a}
	}
	return nil
}

// ownOf is those of as this machine knows itself, as a control message's
// Own carries them: its interfaces' addresses and its gateway's mapping,
// never an address only the relay named (PathPunched).
func (e *DirectEndpoint) ownOf(as []netip.AddrPort) []string {
	own := e.knownItself()
	var out []string
	for _, a := range as {
		if slices.Contains(own, a) {
			out = append(out, a.String())
		}
	}
	return out
}

// knownItself is the addresses this machine knows itself.
func (e *DirectEndpoint) knownItself() []netip.AddrPort {
	own := e.hostCandidates()
	if m := e.mappedAt.Load(); m != nil {
		own = append(slices.Clone(own), *m)
	}
	return own
}

// ownAddrs is the addresses a peer said it knows itself (its messages'
// Own), of one punch. Safe for concurrent use.
type ownAddrs struct {
	mu sync.Mutex
	as []netip.AddrPort
}

func (o *ownAddrs) reset() {
	o.mu.Lock()
	o.as = nil
	o.mu.Unlock()
}

func (o *ownAddrs) add(as []netip.AddrPort) {
	o.mu.Lock()
	o.as = append(o.as, as...)
	o.mu.Unlock()
}

// all is a copy of them.
func (o *ownAddrs) all() []netip.AddrPort {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.as)
}

// path is a connection to a's path name.
func (o *ownAddrs) path(a netip.AddrPort) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if slices.Contains(o.as, netip.AddrPortFrom(a.Addr().Unmap(), a.Port())) {
		return PathDirect
	}
	return PathPunched
}

// sendLate writes late's candidates on a control exchange, one
// directCandidates line each, none sent before (sent: the first line's),
// MaxCandidates in all; it ends with late or the first failed write (the
// exchange ended).
func (e *DirectEndpoint) sendLate(w io.Writer, sent []netip.AddrPort, late <-chan []netip.AddrPort) {
	enc := json.NewEncoder(w)
	sent = slices.Clone(sent)
	for as := range late {
		var out directCandidates
		from := len(sent)
		for _, a := range as {
			if !slices.Contains(sent, a) && len(sent) < quiclink.MaxCandidates {
				sent = append(sent, a)
				out.Candidates = append(out.Candidates, a.String())
			}
		}
		out.Own = e.ownOf(sent[from:])
		if len(out.Candidates) > 0 && enc.Encode(out) != nil {
			return
		}
	}
}

// readLate reads the peer's later candidates lines on a control exchange
// and hands each new candidate to add, until r ends; own (nil: none kept)
// takes those the peer knows itself, before add sees them.
func (e *DirectEndpoint) readLate(r *bufio.Reader, own *ownAddrs, add func(netip.AddrPort), aux func()) {
	for {
		var c directCandidates
		if readJSONLine(r, &c) != nil {
			return
		}
		if c.Aux {
			if aux != nil {
				aux()
			}
			continue
		}
		as, err := e.candidates(c.Candidates)
		if err != nil {
			return
		}
		if o, err := e.candidates(c.Own); err == nil && own != nil {
			own.add(o)
		}
		for _, a := range as {
			add(a)
		}
	}
}

// inMemory readies an endpoint whose socket is on a test's in-memory
// network (agenttest.WithDirectNet): the socket's own address is its only
// host candidate, and no gateway maps its port (this host's interfaces and
// gateway are not that network's). A test's socket on this host's loopback
// takes the other side's there too.
func (e *DirectEndpoint) inMemory() {
	e.gateway = func() (net.IP, error) { return nil, errors.New("an in-memory network: no gateway") }
	e.inMem = true
	e.loopback = e.loopback || e.ownAddr().Addr().IsLoopback()
}

// hostsFrom takes the endpoint's host candidates from ctx: its DeviceNet
// (WithDeviceNet), and none of the interfaces' when a test's ctx says the
// OS refuses them (agenttest.WithFailingInterfaces).
func (e *DirectEndpoint) hostsFrom(ctx context.Context) {
	e.dev = DeviceNetFrom(ctx)
	if relaydial.NoInterfaces(ctx) {
		e.noHost = true
	}
}

// ownAddr is the socket's address now: a test's rebind (a NAT's new
// mapping) moves it, and a candidate read once would name the old one.
func (e *DirectEndpoint) ownAddr() netip.AddrPort {
	pc, _ := e.socket()
	ua, _ := pc.LocalAddr().(*net.UDPAddr)
	a := ua.AddrPort()
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

// hostCandidates are this machine's addresses on the socket's port
// (DirectOn only): its interfaces', else, where the OS refuses them
// (Android), its device's (dev's list); global and private unicast, no
// loopback, the ones it sends from first (sourceFirst). A device's list never hides interfaces the OS lists: a
// desktop share that was given one (a test's loopback) keeps its LAN
// candidates.
func (e *DirectEndpoint) hostCandidates() []netip.AddrPort {
	if e.hosts != nil {
		return e.hosts
	}
	if !e.noHost {
		if e.inMem {
			return []netip.AddrPort{e.ownAddr()}
		}
		ifaces := net.InterfaceAddrs
		if e.ifaces != nil {
			ifaces = e.ifaces
		}
		if addrs, err := ifaces(); err == nil {
			var as []netip.Addr
			for _, a := range addrs {
				if p, err := netip.ParsePrefix(a.String()); err == nil {
					as = append(as, p.Addr())
				}
			}
			return e.sourceFirst(hostsOn(as, e.ownAddr().Port()))
		}
	}
	if as, ok := e.dev.list(); ok {
		return e.sourceFirst(hostsOn(as, e.ownAddr().Port()))
	}
	return nil
}

// routeTo are the destinations sourceFirst asks the routing about, one per
// family: documentation addresses, which take the default route (nothing is
// sent to them).
var routeTo = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:9"), netip.MustParseAddrPort("[2001:db8::1]:9")}

// sourceFirst is the host candidates as with the addresses this host sends
// from first, and without the other IPv6 addresses of a source's /64: its
// probes and Initials leave from the source, so a stateful firewall at
// either end opens for that address alone, and the others only take places
// of the MaxCandidates a list and the peer's dials are cut to. A Mac gains a
// temporary address a day and sends from the newest, the last it lists: cut
// off, a pair whose one direct path is IPv6 stayed relayed.
func (e *DirectEndpoint) sourceFirst(as []netip.AddrPort) []netip.AddrPort {
	source := e.source
	if source == nil {
		source = routeSource
	}
	var out []netip.AddrPort
	for _, to := range routeTo {
		src, ok := source(to)
		if i := slices.IndexFunc(as, func(a netip.AddrPort) bool { return ok && a.Addr() == src }); i >= 0 {
			out = append(out, as[i])
		}
	}
	from := slices.Clone(out)
	for _, a := range as {
		if !slices.ContainsFunc(from, func(f netip.AddrPort) bool {
			return f == a || f.Addr().Is6() && netip.PrefixFrom(f.Addr(), 64).Masked().Contains(a.Addr())
		}) {
			out = append(out, a)
		}
	}
	return out
}

// hostsOn is as's global and private unicast addresses (no loopback, no
// link-local) on port.
func hostsOn(as []netip.Addr, port uint16) []netip.AddrPort {
	var out []netip.AddrPort
	for _, ip := range as {
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || !ip.IsGlobalUnicast() {
			continue
		}
		out = append(out, netip.AddrPortFrom(ip, port))
	}
	return out
}

// candidate reads one candidate: a unicast address (global or private;
// loopback only with e.loopback) and a port.
func (e *DirectEndpoint) candidate(s string) (netip.AddrPort, error) {
	a, err := netip.ParseAddrPort(strings.TrimSpace(s))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("candidate %q: %w", s, err)
	}
	a = netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
	if a.Port() == 0 || !(a.Addr().IsGlobalUnicast() || e.loopback && a.Addr().IsLoopback()) {
		return netip.AddrPort{}, fmt.Errorf("candidate %q: not a unicast address and port", s)
	}
	return a, nil
}

// Path token (e2ee_tcp.pv tokC, tokS, tokR): an HMAC keyed with an
// exporter of the session's TLS (BIND:direct.token) over the sender's role
// (BIND:direct.role), the attach's epoch (BIND:direct.epoch) and, on a
// direct connection, an exporter of that QUIC connection's TLS
// (BIND:direct.quic; empty on a relayed re-attach, the model's tokR).
const (
	directSessionLabel  = "EXPORTER-nfltr-direct-session"
	directQUICLabel     = "EXPORTER-nfltr-direct-quic"
	directReattachLabel = "EXPORTER-nfltr-direct-reattach"
	directKeyLen        = 32
	roleClient          = 'C'
	roleServer          = 'S'
)

// sessionKey is the session's exporter: the token's key.
func sessionKey(cs tls.ConnectionState) ([]byte, error) {
	return cs.ExportKeyingMaterial(directSessionLabel, nil, directKeyLen)
}

// quicKey is a direct connection's exporter.
func quicKey(q *quic.Conn) ([]byte, error) {
	cs := q.ConnectionState().TLS
	return cs.ExportKeyingMaterial(directQUICLabel, nil, directKeyLen)
}

// reattachKey is an nf1 relayed re-attach's exporter: of that re-attach's
// own TLS handshake (direct_once.pv x2, BIND:once.reattach).
func reattachKey(cs tls.ConnectionState) ([]byte, error) {
	return cs.ExportKeyingMaterial(directReattachLabel, nil, directKeyLen)
}

// pathToken is a token of role for epoch, bound to the direct connection
// whose exporter is qk (nil: a relayed stream).
func pathToken(key []byte, role byte, epoch uint64, qk []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte{role})
	m.Write(binary.AppendUvarint(nil, epoch))
	m.Write(qk)
	return m.Sum(nil)
}

// pathStream is a path stream over a net.Conn (a relayed link session, a
// gRPC stream's session, a QUIC stream of a quiclink Node): its Reset is
// the conn's own (link's Abort, a QUIC stream's cancel) where it has one,
// else a Close. Bytes are counted per path (the client's metrics).
type pathStream struct {
	net.Conn
	sent, recv *atomic.Uint64
	heard      *atomic.Bool // set by its first byte read (nil: none kept)
	end        *streamEnd   // told the read error that ended it (nil: none)
	first      *firstWrite  // written ahead of its first write (nil: none)
	told       *firstRead   // read ahead of its first read (nil: none)
	// wordFirst: a write that fails waits (lastWordWait) until the
	// stream's read ended, so that the session can end with what the far
	// end last said (end.word, DirectSession.lastWord), not with the
	// write's error: the one stream of a client's session that never
	// moves (TestFixedSessionEndsWithWhatItsStreamRead)
	wordFirst bool
	turns     *turns // a direct stream's, with its session's datagrams (nil: none)
}

// firstWrite is bytes a stream sends ahead of anything else, once: the
// agent's token on a direct stream, after its attach (acceptDirect), ahead
// of the path layer's first frame however soon that is written. sending,
// when set, runs just before the bytes leave: the token's trace step
// (BindA), recorded before the client can check the token and bind.
type firstWrite struct {
	once    sync.Once
	b       []byte
	sending func()
	err     error
}

func (f *firstWrite) send(c net.Conn) error {
	f.once.Do(func() {
		if f.sending != nil {
			f.sending()
		}
		_, f.err = c.Write(f.b)
	})
	return f.err
}

func (s pathStream) Read(p []byte) (int, error) {
	n, err := 0, s.told.take(s.Conn)
	if err == nil {
		n, err = s.Conn.Read(p)
	}
	if s.recv != nil {
		s.recv.Add(uint64(n)) // #nosec G115 -- n >= 0
	}
	if n > 0 && s.heard != nil {
		s.heard.Store(true)
	}
	if err != nil && s.turns != nil {
		s.turns.end()
	}
	if err != nil && s.end != nil {
		s.end.end(err)
	}
	return n, err
}

// tellInstance is what a framed session's epoch 0 starts with, from the
// agent, inside the session's TLS and ahead of the path layer's first
// frame: the instance of the process that holds the session (zero: the
// session never moves, nothing re-attaches it), which the client names to
// the relay on a re-attach. It costs no round trip. A share's session, and
// one of an address served with no account, starts with the path layer's
// first frame instead (DirectClient.StartUntold).
func (d *directServer) tellInstance() *firstWrite {
	var i dataplane.Instance
	if d != nil {
		i = d.instance
	}
	return &firstWrite{b: i[:]}
}

// firstRead takes the instance an epoch 0 stream starts with
// (tellInstance), at the client. One reader takes it, the path layer's.
type firstRead struct {
	b    dataplane.Instance
	n    int
	told atomic.Pointer[dataplane.Instance]
}

func (f *firstRead) take(c net.Conn) error {
	if f == nil || f.n == len(f.b) {
		return nil
	}
	n, err := io.ReadFull(c, f.b[f.n:])
	if f.n += n; f.n < len(f.b) {
		return err
	}
	i := f.b
	f.told.Store(&i)
	return nil
}

// instance is what the stream told: the zero instance before it did, or
// when it tells none (f nil).
func (f *firstRead) instance() dataplane.Instance {
	if f == nil {
		return dataplane.Instance{}
	}
	if i := f.told.Load(); i != nil {
		return *i
	}
	return dataplane.Instance{}
}

// MinRTT is the least round trip of the QUIC connection under the stream
// (a quiclink Session, under its TLS for an nf1 session), 0 on any other
// (a relayed one): pathswitch grows a session's window from
// tcpDataWindow to directMaxWindow only on a stream that has one
// (pathswitch.RoundTripper).
func (s pathStream) MinRTT() time.Duration {
	for c := s.Conn; c != nil; {
		if r, ok := c.(pathswitch.RoundTripper); ok {
			return r.MinRTT()
		}
		u, ok := c.(interface{ NetConn() net.Conn })
		if !ok {
			break
		}
		c = u.NetConn()
	}
	return 0
}

// streamEnd is a stream's end hook: fn, once set, is called with the read
// error that ended the stream, before the path layer reads it. The path
// layer reads a stream from the session's construction on, before the
// hook that needs the session can be set: an end that came by then is
// kept, and set calls fn with it (TestStreamEndBeforeItsHookIsKept).
type streamEnd struct {
	mu    sync.Mutex
	fn    func(error)
	ended bool
	err   error         // the first end, when ended
	done  chan struct{} // closed at the first end, once asked for (read)
	deaf  bool          // a failed write stopped waiting before the read ended (word)
}

// word is what the stream's read ended with, the far end's last word on
// it; nil while it reads, and when a failed write stopped waiting for it
// first (unheard): the path layer then closes the stream, and the read
// ends with that close, which is no word of the far end.
func (e *streamEnd) word() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.deaf {
		return nil
	}
	return e.err
}

func (e *streamEnd) unheard() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.deaf = !e.ended
}

// read is closed once the stream's read ended.
func (e *streamEnd) read() <-chan struct{} {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.done == nil {
		e.done = make(chan struct{})
		if e.ended {
			close(e.done)
		}
	}
	return e.done
}

// wait returns once the stream's read ended, at most lastFinWait. Of a
// session that is over that is the client's FIN, its answer to this end's
// last acknowledgement: until then the connection the stream is on, and so
// this program, must stay, or the client asks for that acknowledgement again
// where nothing answers any more.
func (e *streamEnd) wait() {
	t := time.NewTimer(lastFinWait)
	defer t.Stop()
	select {
	case <-e.read():
	case <-t.C:
	}
}

// lastFinWait bounds the wait for one round trip to a client that answered
// one round trip ago: longer than any path's, short for a program's exit
// when the network is lost just then.
const lastFinWait = 2 * time.Second

func (e *streamEnd) set(fn func(error)) {
	e.mu.Lock()
	e.fn = fn
	early, err := e.ended, e.err
	e.mu.Unlock()
	if early {
		fn(err)
	}
}

// end passes a read error that ended the stream to the hook, or keeps the
// first for set.
func (e *streamEnd) end(err error) {
	e.mu.Lock()
	fn := e.fn
	if !e.ended {
		e.ended, e.err = true, err
		if e.done != nil {
			close(e.done)
		}
	}
	e.mu.Unlock()
	if fn != nil {
		fn(err)
	}
}

func (s pathStream) Write(p []byte) (int, error) {
	if s.first != nil {
		if err := s.first.send(s.Conn); err != nil {
			return 0, err
		}
	}
	n, err := s.turns.write(p, s.Conn.Write)
	if s.sent != nil {
		s.sent.Add(uint64(n)) // #nosec G115 -- n >= 0
	}
	if err != nil && s.wordFirst && s.end != nil {
		// the far end closed the stream after its last word (the agent's
		// TLS alert that refused the session, then its close): the path
		// layer ends the stream at this error and would never read it
		t := time.NewTimer(lastWordWait)
		defer t.Stop()
		select {
		case <-s.end.read():
		case <-t.C:
			s.end.unheard()
		}
	}
	return n, err
}

// lastWordWait bounds how long a failed write of a wordFirst stream waits
// for the stream's read to end.
const lastWordWait = time.Second

func (s pathStream) CloseWrite() error {
	if cw, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return s.Conn.Close()
}

func (s pathStream) Reset() error {
	if r, ok := s.Conn.(interface{ Reset() error }); ok {
		return r.Reset()
	}
	return s.Conn.Close()
}

// AbortWith resets the stream with a's code and message where its conn
// carries one (TLS on a link session, a direct QUIC stream), else Reset.
func (s pathStream) AbortWith(a *link.Abort) error {
	if r, ok := s.Conn.(interface{ AbortWith(*link.Abort) error }); ok {
		return r.AbortWith(a)
	}
	return s.Reset()
}

// peekConn replays the byte peekFirst read, then reads the conn itself
// (no buffer on the session's data path).
type peekConn struct {
	net.Conn
	first []byte
}

// CloseWriteSync is the session's (a relayed link session's: TLS on it
// syncs its end through it, tlsend.Conn.CloseWriteSync); nil on a conn
// without one.
func (c *peekConn) CloseWriteSync() error {
	if s, ok := c.Conn.(interface{ CloseWriteSync() error }); ok {
		return s.CloseWriteSync()
	}
	return nil
}

// CloseWriteSyncReceived is the session's: tlsend's reports the next
// hop's receipt through it, so a peerlink.Join onto the TLS ends its hold
// there, not at the far end's ENDACK (link spec/HopHold.tla, mutant
// hold-until-ack: hidden, tlsend fell back to
// CloseWriteSync). On a conn without one, CloseWriteSync's, then received.
func (c *peekConn) CloseWriteSyncReceived(received func()) error {
	if s, ok := c.Conn.(interface{ CloseWriteSyncReceived(func()) error }); ok {
		return s.CloseWriteSyncReceived(received)
	}
	if err := c.CloseWriteSync(); err != nil {
		return err
	}
	received()
	return nil
}

func (c *peekConn) Read(p []byte) (int, error) {
	if len(c.first) > 0 && len(p) > 0 {
		n := copy(p, c.first)
		c.first = c.first[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// CloseWrite and Reset are the conn's (tlsend resets a link session with
// its Reset, link's Abort), as pathStream's.
func (c *peekConn) CloseWrite() error { return pathStream{Conn: c.Conn}.CloseWrite() }
func (c *peekConn) Reset() error      { return pathStream{Conn: c.Conn}.Reset() }

// AbortWith is the conn's (tlsend.Conn.AbortWith), else its Reset.
func (c *peekConn) AbortWith(a *link.Abort) error {
	if s, ok := c.Conn.(interface{ AbortWith(*link.Abort) error }); ok {
		return s.AbortWith(a)
	}
	return c.Reset()
}

// peekFirst reads s's first byte (bounded by d) and returns s with it put
// back.
func peekFirst(s net.Conn, d time.Duration) (byte, net.Conn, error) {
	_ = s.SetReadDeadline(time.Now().Add(d))
	var b [1]byte
	_, err := io.ReadFull(s, b[:])
	_ = s.SetReadDeadline(time.Time{})
	if err != nil {
		return 0, nil, err
	}
	return b[0], &peekConn{Conn: s, first: b[:]}, nil
}

// psConn is a pathswitch Conn as the net.Conn crypto/tls runs on. A read
// deadline (SetDeadline, SetReadDeadline: the agent's handshake bound)
// resets the session when it passes; write deadlines are ignored
// (crypto/tls sets one to now after its close_notify, which must still
// go out). Reset is the session's reset. first is the first stream, for
// the addresses.
type psConn struct {
	*pathswitch.Conn
	first    net.Conn
	deadline atomic.Pointer[time.Timer]
	closed   atomic.Bool   // Close or Reset began: this end is over before Done
	meter    *meters       // the path choice's measure of it (nil: none)
	in       atomic.Int64  // the session's bytes its program read (Bytes)
	over     chan struct{} // closed by lose: no stream carries the session any more
	overOnce sync.Once
}

func newPSConn(c *pathswitch.Conn, first net.Conn) *psConn {
	return &psConn{Conn: c, first: first, over: make(chan struct{})}
}

// lose resets a session that no stream will carry again: its only stream
// ended (a session that never moves), or its end and the reason went out
// on the stream's own reset (AbortWith) or came in on it (the client's
// fallback). The path layer keeps the reset for a peer that still opens
// a stream (pathswitch's Abort, up to Config.Detach), but nothing waits
// for that answer: Reset returns at once and ended is closed now.
func (c *psConn) lose() {
	c.overOnce.Do(func() { close(c.over) })
	c.Abort()
}

// ended is closed once the session is over: the path layer's Done, or
// lose.
func (c *psConn) ended() <-chan struct{} {
	select {
	case <-c.over:
		return c.over
	default:
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-c.Done():
		case <-c.over:
		}
		close(done)
	}()
	return done
}

// Close ends this end's reading (a Read waiting on another goroutine
// returns net.ErrClosed at once: TestPSConnCloseWakesARead) and its
// direction (END), and returns once the peer acknowledged every byte and
// the END: a caller that ends the stream under it or exits right after
// Close loses none of them (TestPSConnCloseDeliversTheTail). When the
// session fails first, nothing is heard from the peer for
// pathswitch.Config.Linger (it is gone: TestPSConnCloseGonePeerWithinLinger),
// nothing is acknowledged for pathswitch.Config.Detach while the peer
// keeps answering (WaitAcked's progress rule: a broken or hostile peer
// holds no Close longer; link spec/RelayedClose.tla, mutant
// liveness-counts-as-progress) or psCloseBound passes, it resets the session and returns an error: the
// peer may not hold them (TestPSConnCloseReportsAnUnackedEnd). Then, in
// the background, pathswitch's Close waits for the peer's end (crypto/tls
// sends close_notify above but never ends the stream under it, so each
// end's Close ends its direction; the peer's bytes are taken and dropped
// meanwhile) and ends the session cleanly, or resets it once the peer is
// silent for its Linger. If it dropped bytes of the peer's unread (its
// close_notify after this end's, crossing), the session can end only
// reset: Close sends that reset before it returns, so a caller that ends
// the transport next leaves the peer no Detach to wait out
// (TestDatagramDirectMovesAndFallsBack's leak). When the
// peer's END came (pathswitch PeerEnded), Close returns once the session
// is done (its ACK of that END and its FIN written; the client's: the
// agent's FIN taken, which says the agent has that ACK), at most psLinger, as
// long as a live peer waits for it (pipe TestPipeLastAckLost):
// the peer's END comes with its own Close (crypto/tls ends both reads
// above at close_notify), and a caller that exits right after a Close that
// returned at its own END's ACK dropped the ACK of that END still queued;
// the peer's Close failed with this error
// (TestPSConnCloseThenExitAcknowledgesThePeersEnd).
func (c *psConn) Close() error {
	c.closed.Store(true)
	_ = c.CloseWrite() // the END first, then CloseRead's ACK of the peer's: the peer has the END once that ACK ends its WaitAcked (pathswitch PeerEnded)
	_ = c.CloseRead()
	if !c.WaitAcked(c.Written()+1, psCloseBound) { // +1: the END
		c.Abort()
		return fmt.Errorf("close: the peer did not acknowledge the stream's end: %w", pathswitch.ErrReset)
	}
	if c.Dropped() { // the peer's bytes dropped unread: its end is a reset, sent now while the stream is up
		c.Abort()
		return nil
	}
	go func() { _ = c.Conn.Close() }()
	if c.PeerEnded() { // the session ends now: this end's ACK of the peer's END and its FIN out before a caller that exits next drops the stream
		t := time.NewTimer(psLinger)
		defer t.Stop()
		select {
		case <-c.Done():
		case <-c.over: // no stream is left to write them on
		case <-t.C:
		}
	}
	return nil
}

// directMaxWindow is a direct session's window at most: pathswitch's (the bytes a sender
// keeps until its peer acknowledged them) and its QUIC stream's, each starting at
// tcpDataWindow and growing while the reader keeps up (pathswitch and quiclink
// Config.MaxWindow; pathswitch's on a stream with a round trip, pathStream.MinRTT: a
// relayed one keeps tcpDataWindow, link's window there). One session's rate is at most
// its window per round trip: 16 MiB held one Helsinki -> Singapore connection (260 ms) at
// 0.35-0.45 Gbit/s; 64 MiB carries about 1.5 Gbit/s there
// (TestDirectSessionWindowCoversALongFatPath). A session buffers at most its window
// unacknowledged at its sender and that plus tcpDataWindow / 2 at its receiver: a slow
// reader's (its ACKs gated on its reads) 16 MiB and 24 MiB, not 64 and 96
// (TestDirectPathWindowIsTheDataWindow).
const directMaxWindow = 4 * tcpDataWindow

// psLinger is how long a session's Close (and the wait for its END's
// acknowledgement) waits with nothing heard from the peer before it takes
// the peer as gone and resets: longer than a move to the other path, which
// is that long a silence (the direct connection's liveness, 4.5 s, then a
// re-attach's round trips). pathswitch's 5 s default reset a session whose
// END was in flight when its direct path died
// (TestPipeFallbackAfterHalfClose in pipe/cmd/nfltr-pipe).
const psLinger = 15 * time.Second

// psCloseBound: how long Close waits for the peer to acknowledge its end
// while acknowledgements keep advancing: a full window (tcpDataWindow,
// 16 MiB) at 256 kbit/s. A gone peer ends the wait at Linger, one that
// acknowledges nothing at Detach; a 30 s bound on the whole wait reset a
// lossy direct session still delivering its tail
// (net-100mbit-150ms-loss1-direct, 4 MiB took 33 s).
const psCloseBound = 10 * time.Minute

func (c *psConn) LocalAddr() net.Addr  { return c.first.LocalAddr() }
func (c *psConn) RemoteAddr() net.Addr { return c.first.RemoteAddr() }

// Reset: the session's reset (tlsend.Conn.Reset closes its raw conn
// without close_notify). It returns once the peer has the ABORT (the
// session's end), at most psResetBound: a caller that exits right after
// it still resets its peer, which otherwise read the stream's end as a
// lost path and failed only at its detach bound
// (TestPSConnResetReachesAPeerBeforeExit).
func (c *psConn) Reset() error {
	c.closed.Store(true)
	c.Abort()
	t := time.NewTimer(psResetBound)
	defer t.Stop()
	select {
	case <-c.Done():
	case <-c.over:
	case <-t.C:
	}
	return nil
}

// AbortWith is Reset with a's code and message for the peer: the stream
// the session is on is reset with them first (a relayed one's link
// session under its TLS, a direct one's QUIC stream), then the session.
// The path layer's ABORT counts bytes and names no reason, so the reason
// rides the stream's own reset, as a relay's reason for a session it cuts
// does, and the peer that reads one of the two access reasons there ends
// its session with it instead of re-attaching (DirectSession.fallback).
// The reset itself is the path layer's, sealed like every frame; only the
// reason is a relayed hop's to pass on (or to state itself, as it may for
// any session). It does not wait as Reset does: the stream that would
// carry the path layer's ABORT is the one just reset, and a peer that
// still opens another is answered there (pathswitch's linger).
func (c *psConn) AbortWith(a *link.Abort) error {
	c.closed.Store(true)
	if s, ok := c.Current().(interface{ AbortWith(*link.Abort) error }); ok {
		_ = s.AbortWith(a)
	}
	c.lose()
	return nil
}

// Bytes is the session's bytes read and written so far by this end's
// program: an organisation session's audit record (orgaudit End.In, Out).
func (c *psConn) Bytes() (read, written int64) {
	return c.in.Load(), int64(c.Written()) // #nosec G115 -- a session's byte count
}

// psResetBound: how long Reset waits for the peer to take the ABORT.
const psResetBound = 2 * time.Second

func (c *psConn) SetDeadline(t time.Time) error {
	var nt *time.Timer
	if !t.IsZero() {
		nt = time.AfterFunc(time.Until(t), c.Abort)
	}
	if old := c.deadline.Swap(nt); old != nil {
		old.Stop()
	}
	return nil
}
func (c *psConn) SetReadDeadline(t time.Time) error { return c.SetDeadline(t) }
func (c *psConn) SetWriteDeadline(time.Time) error  { return nil }

// errDirectRefused: a direct path refused by its binding check.
var errDirectRefused = errors.New("direct path refused")
