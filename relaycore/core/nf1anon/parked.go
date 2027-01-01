// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1anon

import (
	"net/netip"
	"time"

	"github.com/nfltr/nfltr/relaycore/platform/metrics"
	"github.com/spf13/viper"
	"golang.org/x/time/rate"
)

// ParkedSettings are the nf1.parked.* settings: the class of addresses with
// no account that a person's own computer keeps registered
// (agentservices.ParkedHeader, spec/ParkedAddr.tla).
// It has places of its own, so it never takes one of a share's address.
type ParkedSettings struct {
	Enabled     bool
	Max         int           // on this replica
	SourceMax   int           // of one source (IPv4 address, IPv6 /64)
	PrefixMax   int           // of one IPv6 /48
	NewKeys     int           // keys the relay does not know that one source brings at once
	NewKeyEvery time.Duration // then one each
	LegBytes    int64         // bytes one relayed leg carries, both ways
	BucketBytes int           // relayed bytes of one key, over all its sessions and registrations
	BucketRate  float64       // its refill, bytes a second
	Idle        time.Duration // a key nobody reached for that long ends
	Heartbeat   time.Duration // the relay's heartbeat to such an agent
}

func parkedSettings(v *viper.Viper) ParkedSettings {
	return ParkedSettings{
		Enabled:     v.GetBool("nf1.parked.enabled"),
		Max:         v.GetInt("nf1.parked.max"),
		SourceMax:   v.GetInt("nf1.parked.source_max"),
		PrefixMax:   v.GetInt("nf1.parked.prefix_max"),
		NewKeys:     v.GetInt("nf1.parked.new_keys"),
		NewKeyEvery: v.GetDuration("nf1.parked.new_key_every"),
		LegBytes:    v.GetInt64("nf1.parked.leg_bytes"),
		BucketBytes: v.GetInt("nf1.parked.bucket_bytes"),
		BucketRate:  v.GetFloat64("nf1.parked.bucket_rate"),
		Idle:        v.GetDuration("nf1.parked.idle"),
		Heartbeat:   v.GetDuration("nf1.parked.heartbeat"),
	}
}

// parked is the class's state, under its Registry's mu.
type parked struct {
	s       ParkedSettings
	keys    map[string]*parkedKey      // the keys the relay knows, by agent id
	sources map[netip.Addr]*parkedFrom // by source, and by IPv6 /48 (prefixKey)
	open    int
}

// parkedKey is one key: it outlives its registrations, or a new one would
// have a full bucket and a new 30 days.
type parkedKey struct {
	on    bool
	src   netip.Addr // where it is counted while on
	seen  time.Time  // first parked, or last reached
	bytes *rate.Limiter
}

// parkedFrom is a source's, or an IPv6 /48's, part of the class.
type parkedFrom struct {
	open int
	news *rate.Limiter // keys the relay did not know
}

// Why the class refuses a registration, after "nf1: ".
const (
	parkedFull   = "this relay keeps its most addresses with no account: try later, or use another relay"
	parkedSource = "your network keeps its most addresses with no account on this relay"
	parkedNew    = "too many new addresses with no account from your network: try again in an hour"
	parkedIdle   = "nobody reached this address for so long that the relay let it go"
	parkedBarred = "this address was ended after a report"
)

func newParked(s ParkedSettings) *parked {
	return &parked{s: s, keys: map[string]*parkedKey{}, sources: map[netip.Addr]*parkedFrom{}}
}

// prefixKey is the key of src's IPv6 /48 in sources: an address that no
// source has, for a source is the first of a /64.
func prefixKey(src netip.Addr) (netip.Addr, bool) {
	if !src.Is6() {
		return netip.Addr{}, false
	}
	b := netip.PrefixFrom(src, 48).Masked().Addr().As16()
	b[15] = 1
	return netip.AddrFrom16(b), true
}

// from are the places of src: its own, and its /48's.
func (p *parked) from(src netip.Addr) (own, prefix *parkedFrom) {
	get := func(k netip.Addr, scale int) *parkedFrom {
		f := p.sources[k]
		if f == nil {
			f = &parkedFrom{news: rate.NewLimiter(rate.Every(p.s.NewKeyEvery)*rate.Limit(scale), p.s.NewKeys*scale)}
			p.sources[k] = f
		}
		return f
	}
	own = get(src, 1)
	if k, ok := prefixKey(src); ok {
		prefix = get(k, max(p.s.PrefixMax/p.s.SourceMax, 1))
	}
	return own, prefix
}

// admit takes agent id's registration from src (spec Park), or says why not.
// Its own earlier registration is replaced by this one: a connection that
// died unseen never keeps its key's next one out (OwnGhostNeverRefuses).
func (p *parked) admit(id string, src netip.Addr, now time.Time) (why string) {
	p.forget(now)
	k := p.keys[id]
	if k != nil && now.Sub(k.seen) >= p.s.Idle {
		p.leave(k)
		delete(p.keys, id) // if it ever comes again it is a new one
		metrics.NF1Parked(metrics.NF1ParkedIdle)
		return parkedIdle
	}
	own, prefix := p.from(src)
	beside := func(f *parkedFrom, here func(netip.Addr) bool) int {
		if k != nil && k.on && here(k.src) {
			return f.open - 1
		}
		return f.open
	}
	open := p.open
	if k != nil && k.on {
		open--
	}
	switch {
	case open >= p.s.Max:
		return parkedFull
	case beside(own, func(a netip.Addr) bool { return a == src }) >= p.s.SourceMax,
		prefix != nil && beside(prefix, func(a netip.Addr) bool { x, _ := prefixKey(a); y, _ := prefixKey(src); return x == y }) >= p.s.PrefixMax:
		return parkedSource
	}
	if k == nil {
		if own.news.TokensAt(now) < 1 || prefix != nil && prefix.news.TokensAt(now) < 1 {
			return parkedNew
		}
		own.news.AllowN(now, 1)
		if prefix != nil {
			prefix.news.AllowN(now, 1)
		}
		k = &parkedKey{seen: now, bytes: rate.NewLimiter(rate.Limit(p.s.BucketRate), p.s.BucketBytes)}
		p.keys[id] = k
	}
	p.leave(k)
	k.on, k.src = true, src
	p.open++
	own.open++
	if prefix != nil {
		prefix.open++
	}
	return ""
}

// leave gives k's places back.
func (p *parked) leave(k *parkedKey) {
	if !k.on {
		return
	}
	k.on = false
	p.open--
	own, prefix := p.from(k.src)
	own.open--
	if prefix != nil {
		prefix.open--
	}
}

// forget drops what the relay need not know any more once the maps grew past
// four times the class: a key that is not on and has a full bucket, a source
// with no place and its new keys back; then, while a map is still too large,
// any key that is not on and any source with no place.
func (p *parked) forget(now time.Time) {
	limit := 4 * max(p.s.Max, 1)
	for _, any := range []bool{false, true} {
		if len(p.keys) > limit {
			for id, k := range p.keys {
				if !k.on && (any || k.bytes.TokensAt(now) >= float64(k.bytes.Burst())) {
					delete(p.keys, id)
				}
			}
		}
		if len(p.sources) > limit {
			for a, f := range p.sources {
				if f.open == 0 && (any || f.news.TokensAt(now) >= float64(f.news.Burst())) {
					delete(p.sources, a)
				}
			}
		}
	}
}

// Parked is whether agentID is an address of the class, registered here.
func (r *Registry) Parked(agentID string) bool {
	if r == nil || !IsAgent(agentID) {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.src[agentID].parked
}

// ParkedHeartbeat is the relay's heartbeat to the agents of the class.
func (r *Registry) ParkedHeartbeat() time.Duration { return r.s.Parked.Heartbeat }

// parkedLeg is the budget of a relayed leg to agentID while it is parked here
// (spec Carry), else nil. A share it bound itself to changes nothing: such an
// address carries no file.
func (r *Registry) parkedLeg(agentID string) *Leg {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.src[agentID].parked {
		return nil
	}
	k := r.parked.keys[agentID]
	if k == nil {
		return &Leg{r: r, ended: true, parked: true}
	}
	k.seen = r.now()
	return &Leg{r: r, src: r.src[agentID].src, b: k.bytes, left: r.s.Parked.LegBytes, Time: r.s.LegTime, parked: true}
}

// Bar ends agentID's registration, of either class, and refuses its next ones
// until barred is false: an operator's answer to a report (spec Report). Its
// open connections end now.
func (r *Registry) Bar(agentID string, barred bool) {
	if r == nil || !IsAgent(agentID) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !barred {
		delete(r.barred, agentID)
		return
	}
	r.barred[agentID] = struct{}{}
	for _, end := range r.ends[agentID] {
		end()
	}
}

// OnBar has end called when agentID is barred, at once if it is already;
// forget it with the returned func.
func (r *Registry) OnBar(agentID string, end func()) (forget func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.barred[agentID]; ok {
		end()
		return nop
	}
	key := new(byte)
	if r.ends[agentID] == nil {
		r.ends[agentID] = map[*byte]func(){}
	}
	r.ends[agentID][key] = end
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if delete(r.ends[agentID], key); len(r.ends[agentID]) == 0 {
			delete(r.ends, agentID)
		}
	}
}
