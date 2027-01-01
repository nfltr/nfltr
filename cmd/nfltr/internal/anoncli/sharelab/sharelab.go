// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package sharelab is a share's whole network in a testing/synctest bubble,
// every hop of it lossy: the relays, each party's connections to them and
// the direct path between the parties. The share engine's loss matrix
// (anoncli TestShareLossMatrix) and the apps' (mobile/share,
// mobile/desktop) run their cells on it, so a cell means the same in each.
package sharelab

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2" // nosemgrep: math-random-used -- a seeded test schedule
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	qsimnet "github.com/nfltr/quic-go/testutils/simnet"
)

// Path is how a cell's bytes may go.
type Path string

const (
	// Direct: the parties reach each other; the share starts relayed and
	// moves (the relay is the slower way).
	Direct Path = "direct"
	// Relay: one relay, each party's leg racing QUIC against TCP.
	Relay Path = "relay"
	// RelayTCP: one relay, the parties' UDP blocked: TCP legs.
	RelayTCP Path = "relay-tcp"
	// Chained: the receiver claims at a relay of its own, which chains the
	// claim to the code's, and its nf1 leg ends at another replica than the
	// sender's, which forwards the session.
	Chained Path = "chained"
)

// Paths are every path; Losses the share of packets each hop loses.
var (
	Paths  = []Path{Direct, Relay, RelayTCP, Chained}
	Losses = []float64{0, 0.01, 0.05, 0.10}
)

// CaseNamesSize is the bytes of CaseNames' files.
const CaseNamesSize = 2

// CaseNames makes Photo.jpg and photo.jpg to share beside a cell's file.
// arrived checks both in dir, the second under another name where the disk
// takes the two names for one.
func CaseNames(t *testing.T) (paths []string, arrived func(dir string)) {
	t.Helper()
	paths = []string{filepath.Join(t.TempDir(), "Photo.jpg"), filepath.Join(t.TempDir(), "photo.jpg")}
	for i, p := range paths {
		if err := os.WriteFile(p, []byte{'0' + byte(i)}, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	names := []string{"Photo.jpg", "photo.jpg"}
	if _, err := os.Stat(filepath.Join(filepath.Dir(paths[0]), names[1])); err == nil {
		names[1] = "photo (1).jpg"
	}
	return paths, func(dir string) {
		t.Helper()
		for i, n := range names {
			if b, err := os.ReadFile(filepath.Join(dir, n)); err != nil || string(b) != string(rune('0'+i)) { // #nosec G304 -- a fixed name in the folder a test made
				t.Errorf("%s: %q, %v: not the file sent", n, b, err)
			}
		}
	}
}

// Bound is the longest a cell of size bytes may take, on the bubble's
// clock: several times what TCP legs need at the highest loss.
func Bound(size int64) time.Duration {
	return 30*time.Minute + time.Duration(size>>20)*2*time.Minute
}

const (
	delay = 20 * time.Millisecond // one way, each hop
	// linger outlasts what a finished share leaves by design (an agent's
	// 30 s detach) before the bubble checks that nothing is left.
	linger = 31 * time.Second
)

// Lab is one cell's network. Its fields are what a share's env takes
// (anoncli.Lab).
type Lab struct {
	Home, Own string // the sender's share relay, and the one the receiver claims at (Chained: another)
	HomeRV    *anonshare.Rendezvous
	HTTP      *http.Client
	List      relaylist.List
	NF1       func() nfnet.Config
	Sender    func(context.Context) context.Context
	Receiver  func(context.Context) context.Context

	path Path
	udp  *router
	tcp  *anonrelaytest.Lossy
	// own are the sender's and the receiver's TCP connections, each side's
	// apart (Split; else nil: both sides' are tcp's), and HTTPOf each
	// side's client of the share relays.
	own    [2]*anonrelaytest.Lossy
	queued [2]atomic.Int64 // what a dial of the side waits (Queue)
	HTTPOf [2]*http.Client
	// bytes: relayed over TCP to the receiver, and across the replica link
	tcpIn, hop atomic.Int64
	socks      atomic.Uint32
	// when the last byte landed, and when each side said done (Unix ns)
	landed atomic.Int64
	ended  sync.Map // side -> time.Time
	// each side's direct sockets, for Move
	mu      sync.Mutex
	sockets [2][]*socket
}

// EndSlack is how long after the last byte landed either side of a
// lossless share may take to say done: the answer, the end words and the
// closes, a few round trips. A chained one is 120 ms here, so it has
// more. Under a listener's shortest drain (0.5 s): no side waits for its
// own.
func EndSlack(path Path) time.Duration {
	if path == Chained {
		return 300 * time.Millisecond
	}
	return 200 * time.Millisecond
}

// Landed is the receiver's count of size bytes: the last byte's time.
func (l *Lab) Landed(n, size int64) {
	if n >= size {
		l.landed.CompareAndSwap(0, time.Now().UnixNano())
	}
}

// Ended is side ("send", "receive") saying done.
func (l *Lab) Ended(side string) { l.ended.Store(side, time.Now()) }

// checkEnd: both sides said done within slack of the last byte.
func (l *Lab) checkEnd(t *testing.T, slack time.Duration) {
	t.Helper()
	last := time.Unix(0, l.landed.Load())
	for _, side := range []string{"send", "receive"} {
		at, ok := l.ended.Load(side)
		if l.landed.Load() == 0 || !ok {
			t.Errorf("the lab was not told of the last byte (Landed) or of the %s side's end (Ended)", side)
			continue
		}
		if d := at.(time.Time).Sub(last); d > slack {
			t.Errorf("the %s side said done %v after the last byte, want %v or less", side, d, slack)
		}
	}
}

// New is a cell's network, made inside its bubble; the test's cleanup ends
// it. nf1 is its nf1 relay's name, as the minted addresses name it: one of
// the process's nf1.hosts, which the calling package sets once with the
// relay's other nf1 settings (they are the process's).
func New(t *testing.T, nf1 string, seed uint64, path Path, loss float64) *Lab {
	t.Helper()
	return newLab(t, nf1, seed, path, loss, nil, false)
}

// Split is New whose sides have networks of their own, so that one may
// fall silent (Silence) or be slow while the other works: the sender's
// carries rates[0] bytes a second, the receiver's rates[1]. Where the legs
// ride TCP a side's connections share its rate as 8 long transfers do, an
// eighth each. A side is Sender or Receiver.
func Split(t *testing.T, nf1 string, seed uint64, path Path, loss float64, rates [2]int64) *Lab {
	t.Helper()
	return newLab(t, nf1, seed, path, loss, &rates, false)
}

// SplitCharged is Split whose share pays for its relayed sessions, as at a
// released relay (nf1anon BindShares). On one relay: a chained share's
// sessions are not charged here.
func SplitCharged(t *testing.T, nf1 string, seed uint64, path Path, loss float64, rates [2]int64) *Lab {
	t.Helper()
	return newLab(t, nf1, seed, path, loss, &rates, path != Chained)
}

// The sides of a Split lab.
const (
	Sender   = 0
	Receiver = 1
)

// Silence swallows for d what side sends and what is sent to it, on every
// connection and path: the device stopped, or its network did. Nothing is
// closed. A Split lab's.
func (l *Lab) Silence(side int, d time.Duration) {
	l.own[side].Blackout(d)
	l.udp.silent[side].Store(time.Now().Add(d).UnixNano())
}

// CutTCP ends side's TCP connections at once; it may dial again. A Split
// lab's.
func (l *Lab) CutTCP(side int) { l.own[side].Cut() }

// Queue fills the queue of side's line: every connection's bytes wait d
// more each way from now on, and a dial its two round trips (TCP, TLS). A Split lab's.
func (l *Lab) Queue(side int, d time.Duration) {
	l.own[side].SetDelay(delay + d)
	l.queued[side].Store(int64(4 * d))
}

// CutDirect loses every datagram between the two sides from now on: the
// share goes on through the relay. A Split lab's.
func (l *Lab) CutDirect() { l.udp.noDirect.Store(true) }

// OpenDirect ends a CutDirect: the two sides reach each other from now on.
func (l *Lab) OpenDirect() { l.udp.noDirect.Store(false) }

// BlockUDP loses every datagram between side and the relays from now on, as
// a network that starts to filter UDP: its TCP goes on. A Split lab's.
func (l *Lab) BlockUDP(side int) { l.udp.blocked[side].Store(true) }

// PassUDP ends a BlockUDP of side: its datagrams pass from now on.
func (l *Lab) PassUDP(side int) { l.udp.blocked[side].Store(false) }

// Routes gives each connection of side to a relay, from now on, a route of
// its own by the address it comes from, as a network of several equal ways
// does: the nth one (from 0; a UDP socket or a TCP connection) loses
// bad(n) of its packets, both ways, for its life. It returns how many
// there were so far. A Split lab's, before the share opens.
func (l *Lab) Routes(side int, bad func(n int) float64) (drawn func() int) {
	var n atomic.Int64
	draw := func() float64 { return bad(int(n.Add(1)) - 1) }
	l.own[side].SetRoutes(draw)
	l.udp.routes[side].Store(&routes{draw: draw, loss: map[string]float64{}, rng: rand.New(rand.NewPCG(uint64(side)+1, 0x5e))}) // #nosec G404 G115 -- a seeded test schedule, a side
	return func() int { return int(n.Load()) }
}

// routes are one side's (Routes), by the address of its socket.
type routes struct {
	draw func() float64
	mu   sync.Mutex
	loss map[string]float64
	rng  *rand.Rand
}

// loses reports whether a datagram of the socket at addr is lost.
func (r *routes) loses(addr string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.loss[addr]
	if !ok {
		p = r.draw()
		r.loss[addr] = p
	}
	return r.rng.Float64() < p
}

// Reach lets the two sides of a Chained lab reach each other too, once they
// punch: a home router in front of each passes a datagram only from an
// address that side sent to. Before the share opens.
func (l *Lab) Reach() {
	l.udp.reach = true
	l.udp.opened = map[[2]string]bool{}
}

// Move gives side another address, as a device that joined another network
// or whose router forgot it: its sockets go on from there, what is sent to
// the old address is lost, and its TCP connections end. A Split lab's.
func (l *Lab) Move(side int) {
	l.mu.Lock()
	ss := slices.Clone(l.sockets[side])
	l.mu.Unlock()
	for _, s := range ss {
		l.udp.left.Store(s.LocalAddr().String(), true)
		s.move()
	}
	l.CutTCP(side)
}

// WatchDirect has DirectAt look for the share's bytes from at on.
func (l *Lab) WatchDirect(at time.Time) {
	l.udp.since.Store(at.UnixNano())
	l.udp.first.Store(0)
}

// DirectAt is when the first of the share's bytes since WatchDirect's time
// went between the two sides towards the receiver; the zero time: none yet.
func (l *Lab) DirectAt() (at time.Time) {
	if n := l.udp.first.Load(); n != 0 {
		at = time.Unix(0, n)
	}
	return at
}

// Barred is how many datagrams found no way so far (a blocked network's,
// or between two sides that do not reach each other).
func (l *Lab) Barred() int64 { return l.udp.barred.Load() }

// GotQUIC is how many bytes the relays sent the receiver over QUIC.
func (l *Lab) GotQUIC() int64 { return l.udp.relayIn.Load() }

// GotRelayed is how many bytes the receiver had from the relays.
func (l *Lab) GotRelayed() int64 { return l.udp.relayIn.Load() + l.tcpIn.Load() }

// SentQUIC is how many bytes the sender sent to a relay over QUIC.
func (l *Lab) SentQUIC() int64 { return l.udp.relayOut.Load() }

func newLab(t *testing.T, nf1 string, seed uint64, path Path, loss float64, rates *[2]int64, charged bool) *Lab {
	t.Helper()
	rate := int64(2 << 20)
	if path == Direct { // slow enough that a direct path forms while a file moves
		rate = 512 << 10
	}
	l := &Lab{path: path, udp: &router{path: path,
		relay:  anonrelaytest.NewLossRouter(seed, loss, delay),
		direct: anonrelaytest.NewLossRouter(seed+1<<32, loss, delay)}}
	l.udp.relay.SetRate(rate, 0.1)
	l.udp.direct.SetRate(4<<20, 0.1)
	n := memnettest.NewNet(seed)
	n.Router, n.RelayQUIC, n.ShareQUIC = l.udp, true, true
	l.tcp = anonrelaytest.NewLossy(seed, loss, delay)
	l.tcp.SetRate(rate)
	t.Cleanup(func() { wait(linger) }) // runs after every other cleanup
	t.Cleanup(l.tcp.Stop)
	dial := l.tcp.HTTPClient(n).Transport.(*http.Transport).DialContext
	client := func(dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
		return &http.Client{Transport: &http.Transport{DialContext: dial, DialTLSContext: dial, DisableKeepAlives: true}}
	}
	l.HTTP = client(dial)
	dials := [2]func(context.Context, string, string) (net.Conn, error){dial, dial}
	if rates != nil {
		for i, r := range rates {
			b := anonrelaytest.NewLossy(seed+uint64(i+1)<<16, loss, delay) // #nosec G115 -- a side
			b.SetRate(r / 8)
			b.SetBuffer(1 << 20) // sockets and path together; the relay's window holds 4 MiB more
			t.Cleanup(b.Stop)
			l.own[i], dials[i] = b, b.HTTPClient(n).Transport.(*http.Transport).DialContext
			l.HTTPOf[i] = client(dials[i])
		}
		// a datagram takes the rate of the slower side it passes
		l.udp.up = anonrelaytest.NewLossRouter(seed+2<<32, loss, delay)
		l.udp.up.SetRate(rates[Sender], 0.1)
		l.udp.relay.SetRate(rates[Receiver], 0.1)
		l.udp.direct.SetRate(min(rates[Sender], rates[Receiver]), 0.1)
		l.tcp.SetRate(0) // the replica link: neither side's
	}

	lim := anonshare.DefaultLimits
	home := anonrelaytest.NewSim(t, n, "r3.sim", lim, nil)
	home.RV.NF1Hosts = []string{nf1}
	home.RV.Drain = true // the released relay's default (anon.share.carrier_drain): a cut carrier loses no frame
	entry := func(f *anonrelaytest.Relay, id int, pin string) relaylist.Relay {
		r := f.List(id).Relays[0]
		r.URL, r.Pin = "https://"+f.Host, pin
		return r
	}
	list := func(rs ...relaylist.Relay) relaylist.List {
		return relaylist.List{Seq: 1, Epoch: 1, Expires: time.Now().Add(24 * time.Hour), CodeRelayDigits: 2, Relays: rs}
	}
	l.HomeRV = home.RV
	l.Home, l.Own, l.List = home.Host, home.Host, list(entry(home, 3, ""))
	var near, far *relaycoretest.Relay // the sender's nf1 relay, the receiver's
	if path == Chained {
		own := anonrelaytest.NewSim(t, n, "r7.sim", lim, nil)
		own.RV.NF1Hosts = []string{nf1}
		own.RV.Drain = true
		l.Own, l.List = own.Host, list(entry(home, 3, ""), entry(own, 7, ""))
		pinned := list(entry(home, 3, home.IDPin()), entry(own, 7, own.IDPin())) // the chain's legs check them
		anonrelaytest.Chain(t, func() relaylist.List { return pinned }, map[int]*anonrelaytest.Relay{3: home, 7: own})
		rs := relaycoretest.NewSimReplicas(t, n, func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dial(ctx, network, addr)
			return counted(c, err, &l.hop)
		}, "10.1.0.1", "10.1.0.2")
		near, far = rs[1], rs[0]
	} else {
		if charged {
			near = relaycoretest.NewSimShares(t, n, "10.1.0.1", home.RV)
		} else {
			near = relaycoretest.NewSim(t, n, "10.1.0.1")
		}
		far = near
	}
	l.NF1 = func() nfnet.Config {
		return nfnet.Config{Relay: nf1, AgentRelay: near.GRPC, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
			select {
			case <-time.After(time.Duration(l.queued[Receiver].Load())):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			c, err := dials[Receiver](ctx, "tcp", far.Proxy)
			return counted(c, err, &l.tcpIn)
		}}
	}
	party := func(ctx context.Context, net3 byte, r *relaycoretest.Relay) context.Context {
		ctx = agenttest.WithDirectNet(ctx, func() net.PacketConn {
			s := &socket{open: func() net.PacketConn {
				k := l.socks.Add(1)
				// A blocking socket: one that drops past 32 datagrams waiting
				// loses by this machine's scheduling, not by the cell's rate.
				return qsimnet.NewBlockingSimConn(&net.UDPAddr{IP: net.IPv4(partyNet, net3, byte(k>>8), byte(k)).To4(), Port: 4000}, l.udp) // #nosec G115 -- k is a party index of the lab, far below 65536; its two bytes are the address
			}}
			s.cur = s.open()
			l.mu.Lock()
			l.sockets[net3-1] = append(l.sockets[net3-1], s)
			l.mu.Unlock()
			return s
		})
		return agenttest.WithRelayQUIC(ctx, r.QUIC, r.QUICTLS)
	}
	l.Sender = func(ctx context.Context) context.Context {
		return party(agenttest.WithDialRelay(ctx, dials[Sender]), 1, near)
	}
	l.Receiver = func(ctx context.Context) context.Context { return party(ctx, 2, far) }
	return l
}

// Check: size bytes moved the way the cell says, and a lossless share
// ended with them (checkEnd). A lossless relay cell's
// legs ride QUIC, so the matrix never tests TCP alone unnoticed; under
// loss a leg whose QUIC handshake was lost may stay on TCP, and Stats says
// so. A file too short for a direct path to form in time is not judged.
func (l *Lab) Check(t *testing.T, size int64, loss float64) {
	t.Helper()
	d, u, c := l.udp.directIn.Load(), l.udp.relayIn.Load(), l.tcpIn.Load()
	if loss == 0 {
		l.checkEnd(t, EndSlack(l.path))
	}
	bad := func(why string) { t.Errorf("%s: %s", why, l.Stats()) }
	if l.path != Direct && d > 0 {
		bad("bytes went direct on a relayed cell")
	}
	if size < 1<<20 {
		return
	}
	switch l.path {
	case Direct:
		if d < size/4 {
			bad("the share never moved direct")
		}
	case Relay, Chained:
		if loss == 0 && u < size {
			bad("the receiver's leg did not ride QUIC")
		}
		if loss == 0 && l.udp.relayOut.Load() < size {
			bad("the sender's leg did not ride QUIC on the relay's share port")
		}
		if l.path == Chained && l.hop.Load() < size {
			bad("the replica link did not carry the share")
		}
	case RelayTCP:
		if u > 0 || c < size {
			bad("the receiver's leg did not ride TCP")
		}
	}
}

// Stats is how the receiver's bytes came.
func (l *Lab) Stats() string {
	return fmt.Sprintf("receiver got direct %d, relay QUIC %d, relay TCP %d bytes; sender sent %d over QUIC; replica link %d; datagrams %d sent, %d dropped by the path; TCP %s",
		l.udp.directIn.Load(), l.udp.relayIn.Load(), l.tcpIn.Load(), l.udp.relayOut.Load(), l.hop.Load(), l.udp.sent.Load(), l.udp.barred.Load(), l.tcp.Stats())
}

// Way is the carrier most of the receiver's bytes came on.
func (l *Lab) Way() string {
	d, u, c := l.udp.directIn.Load(), l.udp.relayIn.Load(), l.tcpIn.Load()
	switch {
	case d >= u && d >= c:
		return "direct"
	case u >= c:
		return "quic"
	}
	return "tcp"
}

// partyNet is the parties' first address byte. 11/8 is not private, so
// their direct path is an internet one, which the path choice compares
// with the relay.
const partyNet = 11

// router carries the cell's datagrams: party to party (Direct cells only),
// a party to a relay (not where its UDP is blocked), relay to relay.
type router struct {
	path          Path
	relay, direct *anonrelaytest.LossRouter
	up            *anonrelaytest.LossRouter // a Split lab's datagrams from the sender to a relay
	noDirect      atomic.Bool               // CutDirect
	blocked       [2]atomic.Bool            // each side's UDP to the relays (BlockUDP)
	routes        [2]atomic.Pointer[routes] // Routes'
	silent        [2]atomic.Int64           // until when each side's are swallowed (Silence; UnixNano)
	// bytes sent towards the receiver on each path, and by the sender to a
	// relay; datagrams sent, and barred by the cell's path (not its loss)
	directIn, relayIn, relayOut, sent, barred atomic.Int64
	// first is when the first datagram of the share's bytes since since
	// went direct towards the receiver (DirectSince; UnixNano)
	since, first atomic.Int64
	left         sync.Map // the addresses Move left, by name
	reach        bool     // Reach
	mu           sync.Mutex
	opened       map[[2]string]bool // Reach's: who sent to whom
}

// punched notes a datagram from from to to and reports whether to's router
// lets it in.
func (r *router) punched(from, to string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.opened[[2]string{from, to}] = true
	return r.opened[[2]string{to, from}]
}

func (r *router) AddNode(a net.Addr, p qsimnet.PacketReceiver) {
	r.relay.AddNode(a, p)
	r.direct.AddNode(a, p)
	if r.up != nil {
		r.up.AddNode(a, p)
	}
}

func (r *router) SendPacket(p qsimnet.Packet) error {
	r.sent.Add(1)
	from, to := partyOf(p.From), partyOf(p.To)
	for _, side := range []byte{from, to} {
		if side != 0 && time.Now().UnixNano() < r.silent[side-1].Load() {
			r.barred.Add(1)
			return nil
		}
	}
	switch {
	case from != 0 && to != 0:
		if r.path != Direct && !r.reach || r.noDirect.Load() || r.reach && !r.punched(p.From.String(), p.To.String()) {
			r.barred.Add(1)
			return nil
		}
		if _, left := r.left.Load(p.To.String()); left {
			r.barred.Add(1)
			return nil
		}
		if to == 2 {
			r.directIn.Add(int64(len(p.Data)))
			if at := r.since.Load(); at != 0 && len(p.Data) > 1000 && p.Data[0]&0x80 == 0 && time.Now().UnixNano() >= at { // a full 1-RTT packet
				r.first.CompareAndSwap(0, time.Now().UnixNano())
			}
		}
		return r.direct.SendPacket(p)
	case (from != 0 || to != 0) && (r.path == RelayTCP || r.blocked[max(from, to)-1].Load()):
		r.barred.Add(1)
		return nil
	case from != 0 || to != 0:
		side, addr := from, p.From.String()
		if to != 0 {
			side, addr = to, p.To.String()
		}
		if rs := r.routes[side-1].Load(); rs != nil && rs.loses(addr) {
			return nil
		}
		if to == 2 {
			r.relayIn.Add(int64(len(p.Data)))
		}
	}
	if from == 1 {
		r.relayOut.Add(int64(len(p.Data)))
		if r.up != nil {
			return r.up.SendPacket(p)
		}
	}
	return r.relay.SendPacket(p)
}

// partyOf is 1 for the sender's sockets, 2 the receiver's, 0 a relay's.
func partyOf(a net.Addr) byte {
	if u, ok := a.(*net.UDPAddr); ok {
		if ip := u.IP.To4(); ip != nil && ip[0] == partyNet {
			return ip[1]
		}
	}
	return 0
}

// socket is a device's direct socket, which Move gives another address. It
// has no more methods than a net.PacketConn: quic-go writes past WriteTo on
// anything more.
type socket struct {
	open   func() net.PacketConn
	mu     sync.Mutex
	cur    net.PacketConn
	read   time.Time // the read deadline
	closed bool
}

func (s *socket) now() net.PacketConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur
}

func (s *socket) move() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	old := s.cur
	s.cur = s.open()
	_ = s.cur.SetReadDeadline(s.read)
	s.mu.Unlock()
	_ = old.Close() // a read on it ends; ReadFrom goes on with the new one
}

func (s *socket) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		c := s.now()
		n, a, err := c.ReadFrom(b)
		s.mu.Lock()
		moved := s.cur != c && !s.closed
		s.mu.Unlock()
		if err == nil || !moved {
			return n, a, err
		}
	}
}

func (s *socket) WriteTo(b []byte, to net.Addr) (int, error) {
	n, err := s.now().WriteTo(b, to)
	if err != nil && errors.Is(err, net.ErrClosed) { // moved under the write: lost, as any datagram may be
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.closed {
			return len(b), nil
		}
	}
	return n, err
}

func (s *socket) Close() error {
	s.mu.Lock()
	s.closed = true
	c := s.cur
	s.mu.Unlock()
	return c.Close()
}

func (s *socket) LocalAddr() net.Addr              { return s.now().LocalAddr() }
func (s *socket) SetDeadline(t time.Time) error    { return s.SetReadDeadline(t) }
func (s *socket) SetWriteDeadline(time.Time) error { return nil }
func (s *socket) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.read = t
	return s.cur.SetReadDeadline(t)
}

type countedConn struct {
	net.Conn
	n *atomic.Int64
}

func counted(c net.Conn, err error, n *atomic.Int64) (net.Conn, error) {
	if err != nil {
		return nil, err
	}
	return countedConn{c, n}, nil
}

func (c countedConn) Read(b []byte) (int, error) {
	k, err := c.Conn.Read(b)
	c.n.Add(int64(k))
	return k, err
}

// wait waits d on the bubble's clock.
func wait(d time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	<-ctx.Done()
}

// Seeds are the seeds each cell runs: LOSSMATRIX_SEEDS (default 1) of them
// from LOSSMATRIX_SEED (default 1).
func Seeds() (first, n uint64) {
	get := func(k string) uint64 {
		if v, err := strconv.ParseUint(os.Getenv(k), 10, 64); err == nil {
			return v
		}
		return 1
	}
	return get("LOSSMATRIX_SEED"), get("LOSSMATRIX_SEEDS")
}

// Sizes are the file sizes a cell runs: one chunk and several, and with
// LOSSMATRIX_BIG=1 one past the 64 MiB a session takes at a time too.
func Sizes() []int64 {
	s := []int64{1 << 10, 6 << 20}
	if os.Getenv("LOSSMATRIX_BIG") == "1" {
		s = append(s, 70<<20)
	}
	return s
}

// Row is a finished cell's line of the loss matrix, for a script that collects them.
func (l *Lab) Row(t *testing.T, engine, direction string, loss float64, size int64, seed uint64, took time.Duration) {
	t.Logf("LOSSMATRIX\t%s\t%s\t%g\t%d\t%s\t%d\t%.2f\t%s", engine, l.path, loss*100, size, direction, seed, took.Seconds(), l.Way())
}

// Blackout swallows for d what every TCP connection of the parties carries,
// the share relay's too: their networks up, nothing behind them. A RelayTCP
// cell has no other way.
func (l *Lab) Blackout(d time.Duration) { l.tcp.Blackout(d) }
