// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package nf1anon is an nf1 address served with no account (spec/NF1Anon.tla): an agent that
// connects with no credential and declares only capability addresses,
// each with its registration proof, is an anonymous principal (provider
// Provider, no owner, agent id AgentID(rid), NotAfter its lifetime). Only
// an nf1 open reaches it (IsAgent), and every relayed leg of its sessions
// is budgeted (Registry.Leg): the relay carries such a session's
// signalling, never its bulk. A rid a share sender bound to its box
// (anonshare FrameBind) is the
// exception: its relayed legs are budgeted as the share's, and end with
// its box.
package nf1anon

import (
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/core/relaystatus"
	"github.com/nfltr/nfltr/relaycore/platform/connlimit"
	"github.com/nfltr/nfltr/relaycore/platform/metrics"
	"github.com/spf13/viper"
	"golang.org/x/time/rate"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Provider is the anonymous principal's provider: no provider chain
// states it (it holds no ':' and no account is behind it).
const Provider = "nf1anon"

// agentPrefix starts an anonymous agent's id: ':' is in no account's agent
// id (identity.AgentRef, ValidService), so no account can take one.
const agentPrefix = "nf1:"

// AgentID is the anonymous agent's id for the first rid it declares.
func AgentID(rid [agentservices.RIDSize]byte) string {
	return agentPrefix + hex.EncodeToString(rid[:])
}

// IsAgent reports whether agentID is an anonymous agent's: no route but an
// nf1 open reaches it (spec/NF1Anon.tla Open, mutant keyed-route).
func IsAgent(agentID string) bool { return strings.HasPrefix(agentID, agentPrefix) }

// Reason is the cut's reason, at both ends (relay proto 52).
const Reason = relayv1.ErrorReason_ERROR_REASON_ACCOUNT_REQUIRED

// why is Reason as a trace names it (spec/NF1Anon.tla CutWhy).
var why = strings.ToLower(strings.TrimPrefix(Reason.String(), "ERROR_REASON_"))

// Msg is the cut's message, at both ends.
const Msg = "nf1: no direct path formed, and this address has no account behind it: relaying needs the serving side's nfltr account"

// Settings are the nf1.anon.* settings (relay-core platform/config).
type Settings struct {
	Enabled     bool
	Lifetime    time.Duration    // a registration's NotAfter after its start
	LegBytes    int64            // bytes one relayed leg carries, both ways
	LegTime     time.Duration    // how long one relayed leg lives
	BucketBytes int              // the source's relayed-byte bucket
	BucketRate  float64          // its refill, bytes a second
	Max         int              // anonymous registrations open on this replica
	SourceMax   int              // anonymous registrations open from one source
	SourceRate  float64          // new anonymous registrations a second from one source
	SourceBurst int              // SourceRate's burst
	Parked      ParkedSettings   // the class of addresses that stay (nf1.parked.*)
	Share       anonshare.Limits // the share mailbox's budget class (nf1.anon.share_*)
	Box         int64            // the relay's box budget Share is held in (anonshare.BoxBudget, read once; 0: none)
}

// ErrNotAnonymous: the connection is no anonymous registration (it
// declares nothing, or something besides capability addresses): it is
// refused as any connection with no credential is.
var ErrNotAnonymous = errors.New("nf1anon: not an anonymous registration")

// Registry admits anonymous registrations on one replica and budgets
// their sessions' relayed legs. Safe for concurrent use.
type Registry struct {
	s          Settings
	hosts      []string
	regs       *connlimit.Accounts
	now        func() time.Time
	countEvent func(string) // metrics.NF1AnonRegistration (a test's own)

	shares atomic.Pointer[anonshare.Rendezvous] // the share boxes rids are bound to (BindShares; nil: none)

	mu      sync.Mutex
	src     map[string]reg               // the agents registered here
	buckets map[netip.Addr]*rate.Limiter // a source's relayed bytes, across its registrations
	legs    map[string]map[*Leg]struct{} // the open relayed legs to a bound rid's agent (W5)
	frames  map[netip.Addr]int64         // the frame bytes held for a source's sessions (Frames)
	holder  map[string]*reg              // the registration that holds a parked key's places
	parked  *parked                      // the class of addresses that stay (parked.go)
	barred  map[string]struct{}          // the agents a report ended (Bar)
	ends    map[string]map[*byte]func()  // what ends an agent's connections (OnBar)
	gone    map[string]time.Time         // the agents whose bound rid's box ended: their relayed opens refused until then (W5)

	tr tracer // -tags relaytrace: spec/NF1Anon.tla's steps (trace_on.go)
}

// reg is a registration's source and NotAfter, and whether it is of the
// class of addresses that stay.
type reg struct {
	src      netip.Addr
	notAfter time.Time
	parked   bool
}

func nop() {}

// account keys every anonymous registration in regs: one account, its
// sources (IPv4, IPv6 /64) counted apart.
const account = "nf1anon"

// New is a registry with s for the relay hosts hosts (nf1.hosts).
func New(s Settings, hosts []string) *Registry {
	return &Registry{
		s: s, hosts: hosts, now: time.Now, countEvent: metrics.NF1AnonRegistration,
		regs: connlimit.NewAccounts(connlimit.Limits{Max: s.Max, SourceMax: s.SourceMax,
			SourceRate: s.SourceRate, SourceBurst: s.SourceBurst}),
		src: map[string]reg{}, buckets: map[netip.Addr]*rate.Limiter{},
		frames: map[netip.Addr]int64{},
		legs:   map[string]map[*Leg]struct{}{}, gone: map[string]time.Time{},
		parked: newParked(s.Parked), holder: map[string]*reg{}, barred: map[string]struct{}{}, ends: map[string]map[*byte]func(){},
	}
}

// BindShares budgets the relayed legs of rids bound to rv's boxes as
// their shares (W5) and takes rv's OnUnbind: when a box ends, its rid's
// open legs end and new ones are refused. Call it before rv serves.
func (r *Registry) BindShares(rv *anonshare.Rendezvous) {
	rv.OnUnbind, rv.OnBind = r.unbind, r.bind
	r.shares.Store(rv)
}

// unbind is OnUnbind (the rendezvous' lock held: it never calls back):
// rid's agent's relayed opens are refused for the registration lifetime
// (no registration made before outlives it), and its open legs end.
func (r *Registry) unbind(rid [agentservices.RIDSize]byte) {
	id, now := AgentID(rid), r.now()
	r.mu.Lock()
	for k, until := range r.gone {
		if now.After(until) {
			delete(r.gone, k)
		}
	}
	r.gone[id] = now.Add(r.s.Lifetime)
	legs := r.legs[id]
	delete(r.legs, id)
	r.mu.Unlock()
	for l := range legs {
		l.unbind()
	}
}

// bind is OnBind (the rendezvous' lock held): rid's box ended and another
// was opened for the same session, so its relayed opens pass again, budgeted
// as the new box's (send/spec/PeerLife.tla Rebox).
func (r *Registry) bind(rid [agentservices.RIDSize]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.gone, AgentID(rid))
}

// boundLeg is the leg of a session to agentID when its rid is bound to a
// share's box (budgeted as the share's, no time limit but the box's), an
// ended one when that box ended (refused), else nil.
func (r *Registry) boundLeg(agentID string, from net.IP) *Leg {
	var s anonshare.BoundShare
	bound := false
	if rv := r.shares.Load(); rv != nil {
		s, bound = rv.Bound(ridOf(agentID))
	}
	r.mu.Lock()
	g, registered := r.src[agentID]
	r.mu.Unlock()
	if bound && registered && from != nil {
		s.Peers(g.src, sourceOf(from)) // never under r.mu: OnUnbind takes r.mu under the rendezvous' lock
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, gone := r.gone[agentID]; gone { // checked after Bound: an unbind before it set gone first
		return &Leg{r: r, ended: true, unbound: true}
	}
	if !bound {
		return nil
	}
	l := &Leg{r: r, share: &s, agent: agentID}
	if r.legs[agentID] == nil {
		r.legs[agentID] = map[*Leg]struct{}{}
	}
	r.legs[agentID][l] = struct{}{}
	return l
}

// ridOf is the rid AgentID made agentID of (zero for a malformed one).
func ridOf(agentID string) [agentservices.RIDSize]byte {
	var rid [agentservices.RIDSize]byte
	if h := agentID[len(agentPrefix):]; hex.DecodedLen(len(h)) <= len(rid) { // a longer id (not AgentID's) would overrun rid
		_, _ = hex.Decode(rid[:], []byte(h))
	}
	return rid
}

// Enabled reports whether r takes anonymous registrations.
func (r *Registry) Enabled() bool { return r != nil && r.s.Enabled }

// Declared are the agent ids of the addresses that decl declares, each of which
// a report may end (OnBar); its agent is the first.
func Declared(decl string) (ids []string) {
	decls, _ := agentservices.Parse(decl) // Register refused what does not parse
	for _, d := range decls {
		ids = append(ids, AgentID(d.NF1))
	}
	return ids
}

// Register checks a connection with no credential from ip that declares
// decl (agentservices.Header, "" none) with the registration proofs regs
// (agentservices.RegHeader): its anonymous principal and the release of
// its registration (once, when the connection ends), ErrNotAnonymous, or
// a gRPC status: InvalidArgument for a proof that does not hold,
// ResourceExhausted (ERROR_REASON_LIMIT_EXCEEDED) over a cap. register
// is the agent's registering stream (ConnectHTTP), which counts against
// the caps; another of its streams (ConnectTCP) joins the registration
// its agent holds here, else it is ErrNotAnonymous. stays is a declaration
// with agentservices.ParkedHeader: its registration is one of the class of
// addresses that stay, whose limits it counts against (ErrNotAnonymous when
// this relay has none).
func (r *Registry) Register(decl string, regs []string, ip net.IP, register, stays bool) (identity.Principal, func(), error) {
	if !r.Enabled() || decl == "" || stays && !r.s.Parked.Enabled {
		return identity.Principal{}, nil, ErrNotAnonymous
	}
	decls, err := agentservices.Parse(decl)
	if err != nil || len(decls) == 0 || slices.ContainsFunc(decls, func(d agentservices.Decl) bool { return d.NF1 == [agentservices.RIDSize]byte{} }) {
		return identity.Principal{}, nil, ErrNotAnonymous // a plain service, a group, HTTP: an account's
	}
	proofs, err := agentservices.ParseReg(regs)
	if err != nil {
		return identity.Principal{}, nil, status.Errorf(codes.InvalidArgument, "%s: malformed", agentservices.RegHeader)
	}
	for _, d := range decls {
		p, ok := proofs[d.NF1]
		if !ok || !slices.ContainsFunc(r.hosts, func(h string) bool { return agentservices.CheckRegistration(h, d.NF1, p) == nil }) {
			r.countEvent(metrics.NF1AnonRefusedProof)
			return identity.Principal{}, nil, status.Errorf(codes.InvalidArgument, "service %s: an address served with no account needs its registration proof for this relay (%s)", d.Name, agentservices.RegHeader)
		}
	}
	if stays && len(decls) != 1 { // its limits are one address's
		return identity.Principal{}, nil, status.Errorf(codes.InvalidArgument, "%s: one address to a connection, not %d", agentservices.ParkedHeader, len(decls))
	}
	src, id := sourceOf(ip), AgentID(decls[0].NF1)
	p := identity.Principal{Provider: Provider, Subject: id[len(agentPrefix):], AgentID: id, NotAfter: r.now().Add(r.s.Lifetime)}
	if !register {
		r.mu.Lock()
		g, ok := r.src[id]
		r.mu.Unlock()
		if !ok {
			return identity.Principal{}, nil, ErrNotAnonymous
		}
		p.NotAfter = g.notAfter
		return p, nop, nil
	}
	r.mu.Lock()
	barred := slices.ContainsFunc(decls, func(d agentservices.Decl) bool { _, ok := r.barred[AgentID(d.NF1)]; return ok })
	r.mu.Unlock()
	if barred {
		return identity.Principal{}, nil, relaystatus.New(codes.PermissionDenied, relayv1.ErrorReason_ERROR_REASON_ACCOUNT_REQUIRED, "nf1: "+parkedBarred).Err()
	}
	if stays {
		return r.registerParked(p, src)
	}
	release, reason := r.regs.Admit(account, src.AsSlice())
	if reason != "" {
		r.countEvent(metrics.NF1AnonRefusedLimit)
		return identity.Principal{}, nil, relaystatus.New(codes.ResourceExhausted, relayv1.ErrorReason_ERROR_REASON_LIMIT_EXCEEDED, "nf1: over the relay's limit on registrations with no account ("+reason+")").Err()
	}
	g := reg{src: src, notAfter: p.NotAfter}
	r.mu.Lock()
	old, had := r.src[id]
	r.src[id] = g
	if old.parked { // the key gave its place among those that stay up
		delete(r.holder, id)
		if k := r.parked.keys[id]; k != nil {
			r.parked.leave(k)
		}
		had = false
	}
	r.mu.Unlock()
	switch { // its holder's next connection takes the registration over
	case had && !r.now().Before(old.notAfter): // before the expired connection's release ran
		r.traceStep(old.src, "Expire")
		r.countEvent(metrics.NF1AnonExpired)
	case had:
		r.traceStep(old.src, "Leave")
	}
	r.traceStep(src, "Register")
	r.countEvent(metrics.NF1AnonRegistered)
	return p, sync.OnceFunc(func() {
		metrics.NF1AnonLeft()
		r.mu.Lock()
		left := r.src[id] == g
		if left {
			delete(r.src, id)
		}
		r.mu.Unlock()
		// Its NotAfter reached is an Expire (NF1Anon.tla) whichever ended
		// the connection first: the hold's timer, or the agent closing
		// it as another of its streams expired.
		switch {
		case left && !r.now().Before(g.notAfter):
			r.traceStep(src, "Expire")
			r.countEvent(metrics.NF1AnonExpired)
		case left:
			r.traceStep(src, "Leave")
		}
		release()
	}), nil
}

// registerParked is Register's for an address that stays, its proof checked:
// p's principal and the release of its places.
func (r *Registry) registerParked(p identity.Principal, src netip.Addr) (identity.Principal, func(), error) {
	id := p.AgentID
	g := &reg{src: src, notAfter: p.NotAfter, parked: true}
	r.mu.Lock()
	why := r.parked.admit(id, src, r.now())
	if why == "" {
		r.src[id] = *g
		r.holder[id] = g
	}
	r.mu.Unlock()
	if why != "" {
		metrics.NF1Parked(metrics.NF1ParkedRefused)
		return identity.Principal{}, nil, relaystatus.New(codes.ResourceExhausted, relayv1.ErrorReason_ERROR_REASON_LIMIT_EXCEEDED, "nf1: "+why).Err()
	}
	metrics.NF1Parked(metrics.NF1ParkedRegistered)
	return p, sync.OnceFunc(func() {
		metrics.NF1ParkedLeft()
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.holder[id] != g { // the key's next connection took its places over
			return
		}
		delete(r.holder, id)
		delete(r.src, id)
		if k := r.parked.keys[id]; k != nil {
			r.parked.leave(k)
		}
	}), nil
}

// SourceOf is the source (an IPv4 address, an IPv6 /64) agentID's
// anonymous registration came from, while it is registered here: what an
// audit line names instead of the agent's owner, which it has none of.
func (r *Registry) SourceOf(agentID string) (netip.Addr, bool) {
	if r == nil {
		return netip.Addr{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	g, ok := r.src[agentID]
	return g.src, ok
}

// traceStep logs a registration's step ev for src.
func (r *Registry) traceStep(src netip.Addr, ev string) {
	defer r.traceLock()()
	r.trace(src, event{Ev: ev}, 0)
}

// event is one line of a trace (-tags relaytrace, trace_on.go): ev the
// step, s the leg, srv its server, n the bytes a Relay carried, why a
// cut's reason.
type event struct {
	Ev  string `json:"ev"`
	S   int    `json:"s,omitempty"`
	Srv string `json:"srv,omitempty"`
	N   int    `json:"n,omitempty"`
	Why string `json:"why,omitempty"`
}

// sourceOf is ip's source key: an IPv4 address, an IPv6 /64.
func sourceOf(ip net.IP) netip.Addr {
	a, _ := netip.AddrFromSlice(ip)
	return connlimit.SourceKey(a)
}

// bucket is the relayed-byte bucket of the agent's source while it is
// registered here, and that source; of the agent itself when its
// registration is another replica's (per replica, as every nf1 cap).
func (r *Registry) bucket(agentID string) (netip.Addr, *rate.Limiter) {
	r.mu.Lock()
	defer r.mu.Unlock()
	g, ok := r.src[agentID]
	key := g.src
	if !ok {
		key = netip.AddrFrom16(ridOf(agentID)) // ponytail: no source known here: the rid's own bucket, which a new registration of another key does not share // ponytail: no source known here: the rid's own bucket, which a new registration of another key does not share
	}
	b := r.buckets[key]
	if b == nil {
		if len(r.buckets) > 4*max(r.s.Max, 1) { // forget the full ones: refilled, nothing to remember
			now := r.now()
			for k, v := range r.buckets {
				if v.TokensAt(now) >= float64(v.Burst()) {
					delete(r.buckets, k)
				}
			}
		}
		b = rate.NewLimiter(rate.Limit(r.s.BucketRate), r.s.BucketBytes)
		r.buckets[key] = b
	}
	return key, b
}

// Leg is the budget of one relayed leg of a session to agentID, nil when
// agentID is no anonymous agent (an account's session is never budgeted:
// NF1Anon.tla NoCutOnAccount). A rid bound to a share's box is budgeted
// as the share's instead (W5), and from (the dialer's address) with its
// agent's source are the share's nf1 peers (anonshare BoundShare.Peers).
func (r *Registry) Leg(agentID string, from net.IP) *Leg {
	if r == nil || !IsAgent(agentID) {
		return nil
	}
	if l := r.parkedLeg(agentID); l != nil {
		return l
	}
	if l := r.boundLeg(agentID, from); l != nil {
		return l
	}
	src, b := r.bucket(agentID)
	l := &Leg{r: r, src: src, b: b, left: r.s.LegBytes, Time: r.s.LegTime}
	defer r.traceLock()()
	l.id = r.trace(src, event{Ev: "Open", Srv: "anon"}, 0)
	return l
}

// Leg counts one relayed leg's bytes, both ways, against the leg's budget
// and its source's bucket (NF1Anon.tla Relay, Cut, TimeCut), or a bound
// rid's against its share (W5).
type Leg struct {
	r      *Registry
	src    netip.Addr
	b      *rate.Limiter
	id     int
	mu     sync.Mutex
	left   int64
	ended  bool
	parked bool          // an address's that stays (parked.go): counted apart, and not in NF1Anon.tla's traces
	Time   time.Duration // the leg's time limit (0: none, a bound rid's: its box's bounds)

	// A bound rid's (W5): its share, its agent (in Registry.legs), its
	// box ended, and OnUnbind's func.
	share    *anonshare.BoundShare
	agent    string
	unbound  bool
	onUnbind func()
}

// OnUnbind sets f, called once (on its own goroutine) when the leg's
// bound share ends (W5): at once if it has. Never for NF1Anon's legs.
func (l *Leg) OnUnbind(f func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.unbound {
		go f()
		return
	}
	l.onUnbind = f
}

// unbind ends the leg: its share's box ended (W5).
func (l *Leg) unbind() {
	l.mu.Lock()
	l.ended, l.unbound = true, true
	f := l.onUnbind
	l.mu.Unlock()
	if f != nil {
		go f()
	}
}

// takeShare is Take for a bound rid's leg: n bytes as its share's, or
// none and the cut (the share refused them and ended).
func (l *Leg) takeShare(n int) (int, time.Duration) {
	l.mu.Lock()
	ended := l.ended
	l.mu.Unlock()
	if ended {
		return 0, 0
	}
	wait, err := l.share.Take(n)
	if err != nil {
		l.endShare()
		return 0, 0
	}
	return n, wait
}

// endShare ends a bound rid's leg: false when it had ended already.
func (l *Leg) endShare() bool {
	l.mu.Lock()
	was := l.ended
	l.ended = true
	l.mu.Unlock()
	if l.agent != "" {
		l.r.mu.Lock()
		delete(l.r.legs[l.agent], l)
		if len(l.r.legs[l.agent]) == 0 {
			delete(l.r.legs, l.agent)
		}
		l.r.mu.Unlock()
	}
	return !was
}

// Take counts n bytes the leg is about to carry: how many of them fit.
// Fewer than n is the cut (Relay of what fits, then Cut): the leg carries
// nothing more. It carries them only after the wait returned: a bound
// rid's, its share's part of the relay's rate (anonshare.Limits.Rate).
func (l *Leg) Take(n int) (int, time.Duration) {
	if l.share != nil {
		return l.takeShare(n)
	}
	defer l.r.traceLock()()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ended {
		return 0, 0
	}
	now := l.r.now()
	fit := min(int64(n), l.left, int64(max(l.b.TokensAt(now), 0)))
	if fit > 0 {
		l.b.AllowN(now, int(fit))
		l.left -= fit
		l.trace(event{Ev: "Relay", S: l.id, N: int(fit)})
		if l.parked {
			metrics.NF1ParkedRelayed(int(fit))
		} else {
			metrics.NF1AnonRelayed(int(fit))
		}
	}
	if fit < int64(n) {
		l.ended = true
		l.countCut(metrics.NF1AnonCutBytes)
		l.trace(event{Ev: "Cut", S: l.id, Why: why})
	}
	return int(fit), 0
}

// TimeUp ends the leg at its time limit (TimeCut): false when it had
// ended already.
func (l *Leg) TimeUp() bool {
	if !l.end(event{Ev: "TimeCut", Why: why}) {
		return false
	}
	l.countCut(metrics.NF1AnonCutTime)
	return true
}

// countCut counts a cut of the leg in its class.
func (l *Leg) countCut(reason string) {
	if l.parked {
		metrics.NF1ParkedCut(reason)
		return
	}
	metrics.NF1AnonCut(reason)
}

// trace writes e, a step of NF1Anon.tla's leg.
func (l *Leg) trace(e event) {
	if !l.parked {
		l.r.trace(l.src, e, l.id)
	}
}

// End notes the leg ended otherwise (its peers ended it, a punch released
// it): false when it had ended already.
func (l *Leg) End() bool { return l.end(event{Ev: "End"}) }

func (l *Leg) end(e event) bool {
	if l.share != nil {
		return l.endShare()
	}
	defer l.r.traceLock()()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ended {
		return false
	}
	l.ended = true
	e.S = l.id
	l.trace(e)
	return true
}

// FromSettings reads the nf1.anon.* settings (platform/config's flags).
func FromSettings() Settings { return fromSettings(viper.GetViper(), anonshare.BoxBudget()) }

// fromSettings is FromSettings from v with the box budget box.
func fromSettings(v *viper.Viper, box int64) Settings {
	return Settings{
		Enabled:     v.GetBool("nf1.anon.enabled"),
		Lifetime:    v.GetDuration("nf1.anon.lifetime"),
		LegBytes:    v.GetInt64("nf1.anon.leg_bytes"),
		LegTime:     v.GetDuration("nf1.anon.leg_time"),
		BucketBytes: v.GetInt("nf1.anon.bucket_bytes"),
		BucketRate:  v.GetFloat64("nf1.anon.bucket_rate"),
		Max:         v.GetInt("nf1.anon.max"),
		SourceMax:   v.GetInt("nf1.anon.source_max"),
		SourceRate:  v.GetFloat64("nf1.anon.source_rate"),
		SourceBurst: v.GetInt("nf1.anon.source_burst"),
		Parked:      parkedSettings(v),
		Share:       shareLimits(v, box),
		Box:         box,
	}
}

// shareLimits are anonshare.DefaultLimits with the nf1.anon.share_* flags
// over them (an unset (0) flag keeps the default), the shares and stalled
// caps then held inside the relay's box budget (anonshare.Limits.WithinBox:
// a share charged its TCP carrier's stalled worst case, 1.5 MiB), except a stalled cap the flag
// sets: the operator's stands (the share relay's install derives it from
// tcp_mem, and the box bounds the QUIC windows a stalled share holds by
// itself; the scaling check's gate 7 holds 36 stalled on the 1 GiB host).
func shareLimits(v *viper.Viper, box int64) anonshare.Limits {
	l := anonshare.DefaultLimits
	if n := v.GetInt64("nf1.anon.share_bytes"); n > 0 {
		l.Cap = n
	}
	if n := v.GetInt64("nf1.anon.share_day_bytes"); n > 0 {
		l.DayBytes = n
	}
	if n := v.GetInt("nf1.anon.share_per_hour"); n > 0 {
		l.PerHour = n
	}
	if n := v.GetInt("nf1.anon.share_failed_claims_per_hour"); n > 0 {
		l.FailedClaims = n
	}
	if n := v.GetInt("nf1.anon.share_sessions"); n > 0 {
		l.Sessions = n
	}
	l.Rate = v.GetInt64("nf1.anon.share_rate")
	l.AppSessions, l.AppDayBytes = v.GetInt("nf1.anon.app_sessions"), v.GetInt64("nf1.anon.app_day_bytes")
	if v.IsSet("nf1.anon.app_life") { // 0 is a choice
		l.AppLife = v.GetDuration("nf1.anon.app_life")
	}
	stalled := v.GetInt("nf1.anon.share_stalled")
	if stalled > 0 {
		l.Stalled = stalled
	}
	l = l.WithinBox(box)
	if stalled > 0 { // the operator's cap stands
		l.Stalled = stalled
	}
	return l
}

// Share is the share mailbox's budget class (nf1.anon.share_*).
func (r *Registry) Share() anonshare.Limits { return r.s.Share }

// Box is the relay's box budget Share's caps are held in, read once with
// them: the QUIC legs' pool is Share().QUICPool(Box()), never a box read
// again later from a grown idle RSS (0: no limit known).
func (r *Registry) Box() int64 { return r.s.Box }
