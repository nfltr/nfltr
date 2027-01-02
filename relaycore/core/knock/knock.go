// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package knock is receive later without stored bytes (spec/Knock.tla).
// A sender parks a share on the relay: its nf1 rid and an anonymous push
// token, proved by the address's registration proof
// (agentservices.CheckRegistration), and may go offline. A receiver whose
// open finds the sender offline knocks with an ephemeral contact: the
// relay keeps a pending request (the rid, the contact, an expiry; never
// file bytes or names) and pushes the token through Pusher (the push names
// nothing). The sender, online again, lists the pending contacts and
// answers each: the relay wakes only the receiver waiting on that contact
// and forgets the request. The transfer then runs on the normal nf1 path,
// end to end encrypted; the relay never carries content here.
//
// State is in memory, per relay process: a restart forgets parked shares
// and requests (the sender parks again when it next starts; a receiver
// whose request is gone knocks again).
package knock

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relaycore/core/pluspass"
	"github.com/nfltr/nfltr/relaycore/platform/connlimit"
)

// RID is a share's id: its nf1 address's rendezvous id.
type RID = [agentservices.RIDSize]byte

// Contact is a receiver's ephemeral contact: 16 random bytes it draws for
// one knock and waits on (a bearer secret: whoever holds it is woken).
type Contact = [16]byte

// Pusher sends a push to a parked share's push token (FCM, APNs: the
// apps' providers, chosen by the token's type; a fake in tests). The push
// carries nothing but the token: the sender's app knows which share the
// token is.
type Pusher interface {
	Push(ctx context.Context, token Token) error
}

// Token is a parked share's push token: an opaque value of a typed kind.
// The relay checks only the type (one of TokenTypes) and that the value
// is 1 to Settings.Token bytes long; no length is fixed. The zero Token is
// none (a sender that is not pushed, as nfltr-send).
type Token struct {
	Type  string // a TokenTypes entry
	Value []byte // opaque to the relay: the push provider's device token
}

// TokenTypes are the push token types a relay takes: FCM registration
// tokens and APNs device tokens.
var TokenTypes = []string{"fcm", "apns"}

// check is ErrToken unless t is none or a type the relay takes with a
// value of 1 to max bytes.
func (t Token) check(max int) error {
	if t.Type == "" && t.Value == nil {
		return nil
	}
	if !slices.Contains(TokenTypes, t.Type) || len(t.Value) == 0 || len(t.Value) > max {
		return ErrToken
	}
	return nil
}

// Settings bound the store.
type Settings struct {
	TTL         time.Duration // a pending request's lifetime
	ParkTTL     time.Duration // a parked share's lifetime after its last park
	PlusParkTTL time.Duration // the same after a park with a Plus pass the relay spent
	Cap         int           // pending requests one share holds at once
	Shares      int           // parked shares the relay holds at once
	Token       int           // a push token's longest length

	// A source (an IPv4 address, an IPv6 /64: connlimit.SourceKey) keeps at
	// most PerSource shares parked, so no one source fills Shares, and its
	// parks and knocks together draw on one token bucket (SourceRate a
	// second, SourceBurst at once). Sources buckets are remembered; past
	// that the least recently seen is forgotten (its parked count is not).
	PerSource   int
	SourceRate  float64
	SourceBurst int
	Sources     int
}

// DefaultSettings: a request waits 15 minutes; a share stays parked a day
// after the sender last parked it, 7 days after a park with a Plus pass; 8 requests a share, 10k shares (about
// 2 MB), push tokens up to 4 KiB (FCM's are ~160 bytes, APNs's 64); a
// source keeps 32 shares parked (a household or a small office behind one
// address) and parks or knocks 30 times at once, then one every 5 s;
// 100k source buckets (about 10 MB).
var DefaultSettings = Settings{TTL: 15 * time.Minute, ParkTTL: 24 * time.Hour, PlusParkTTL: 7 * 24 * time.Hour, Cap: 8, Shares: 10_000, Token: 4096,
	PerSource: 32, SourceRate: 0.2, SourceBurst: 30, Sources: 100_000}

// The store's refusals: each says what happened and the one next step.
var (
	ErrProof      = errors.New("knock: the registration proof does not hold for this rid at this relay; serve the address again (nfltr-send send --keep FILE) and retry")
	ErrNoShare    = errors.New("knock: no share is parked at this address here (never parked, revoked, or expired); ask the sender to start sharing again")
	ErrBusy       = errors.New("knock: this share already has its most pending requests; retry in a few minutes")
	ErrFull       = errors.New("knock: this relay holds its most parked shares or waiting receivers; retry later or use another relay")
	ErrGone       = errors.New("knock: the request is gone (expired, answered elsewhere, or the share was revoked); open the address again")
	ErrToken      = errors.New("knock: the push token is not one this relay takes (type fcm or apns, a value of 1 to 4096 bytes); park again with the app's current push token, or with none")
	ErrPass       = errors.New("knock: the relay refused the Plus pass and parked nothing; park again without it (the share stays parked 24 hours) or with the app's next pass")
	ErrSlow       = errors.New("knock: too many requests about kept shares from your network; retry in a minute")
	ErrSourceFull = errors.New("knock: your network keeps its most shares parked on this relay; revoke one you no longer share (nfltr-send revoke --keep FILE --yes) or wait for one to expire")
	// ErrUpdate is a park whose token set the relay cannot take: a
	// critical type it does not know, or a set that does not follow the
	// frame (relay/proto/wire/carriage); nothing was parked.
	ErrUpdate = errors.New("knock: this relay cannot read the park's tokens and parked nothing; park on another listed relay, or update the app (or nfltr-send)")
)

type request struct {
	until    time.Time
	answered bool          // answered: kept to its expiry only to wake a late Wait; not pending
	woken    chan struct{} // closed on the answer
	gone     chan struct{} // closed on revoke
	waits    int           // the waits held on it now (holdWait)
}

type share struct {
	src   netip.Addr // the source that first parked it (its PerSource count)
	token Token
	until time.Time
	reqs  map[Contact]*request
}

// Store is one relay's parked shares and pending requests. Safe for
// concurrent use.
type Store struct {
	s     Settings
	hosts []string
	push  Pusher
	now   func() time.Time

	mu     sync.Mutex
	shares map[RID]*share
	parks  map[netip.Addr]int // a source's parked shares
	srcs   *simplelru.LRU[netip.Addr, *budget]
	waits  map[netip.Addr]int // the waits a source holds now (limits.go)
	held   int                // the waits the relay holds now

	// Passes checks and spends the Plus passes of parks (nil: the relay
	// takes none): a park with one stays PlusParkTTL.
	Passes *pluspass.Verifier

	// Source is a request's source at ServeHTTP (nil: its RemoteAddr); a
	// relay behind a proxy sets its client-IP rule.
	Source func(*http.Request) netip.Addr
}

// New is a store for the relay hosts hosts (nf1.hosts: a registration
// proof holds for one of them) pushing through push (nil: no push).
func New(s Settings, hosts []string, push Pusher) *Store {
	srcs, _ := simplelru.NewLRU[netip.Addr, *budget](max(s.Sources, 1), nil) // errors only on a size < 1
	return &Store{s: s, hosts: hosts, push: push, now: time.Now, shares: map[RID]*share{}, parks: map[netip.Addr]int{}, waits: map[netip.Addr]int{}, srcs: srcs}
}

// allow takes one park or knock from src's bucket (ErrSlow when it is
// empty).
// st.mu held.
func (st *Store) allow(src netip.Addr, now time.Time) error {
	if !st.budget(src).parks.AllowN(now, 1) {
		return ErrSlow
	}
	return nil
}

// sweep drops every expired share. st.mu held.
func (st *Store) sweep(now time.Time) {
	for id := range st.shares {
		st.live(id, now)
	}
}

func (st *Store) check(rid RID, proof []byte) error {
	for _, h := range st.hosts {
		if agentservices.CheckRegistration(h, rid, proof) == nil {
			return nil
		}
	}
	return ErrProof
}

// live is rid's share with its expired requests dropped (a request at its
// expiry is gone: spec Tick), or nil. st.mu held.
func (st *Store) live(rid RID, now time.Time) *share {
	sh := st.shares[rid]
	if sh == nil {
		return nil
	}
	if !now.Before(sh.until) {
		st.drop(rid, sh)
		return nil
	}
	for c, r := range sh.reqs {
		if !now.Before(r.until) {
			delete(sh.reqs, c)
		}
	}
	return sh
}

// pending counts sh's unanswered requests.
func (sh *share) pending() int {
	n := 0
	for _, r := range sh.reqs {
		if !r.answered {
			n++
		}
	}
	return n
}

// drop forgets rid's share and wakes its waiters with ErrGone. st.mu held.
func (st *Store) drop(rid RID, sh *share) {
	for _, r := range sh.reqs {
		close(r.gone)
	}
	delete(st.shares, rid)
	if st.parks[sh.src]--; st.parks[sh.src] <= 0 {
		delete(st.parks, sh.src)
	}
}

// Park parks rid's share, from src, with the push token (again: a new
// token, its requests kept, its lifetime extended, never shortened). proof
// is the address's registration proof. With a Plus pass (nil: none) the
// relay checks it and spends it for rid at its issuer, and the share stays
// PlusParkTTL instead of ParkTTL; a refused pass parks nothing
// (ErrPass wrapping pluspass's reason).
func (st *Store) Park(ctx context.Context, src netip.Addr, rid RID, proof []byte, token Token, pass []byte) error {
	src = connlimit.SourceKey(src)
	st.mu.Lock()
	err := st.allow(src, st.now()) // before the proof's check: a flood costs no signature checks
	st.mu.Unlock()
	if err != nil {
		return err
	}
	if err := st.check(rid, proof); err != nil {
		return err
	}
	if err := token.check(st.s.Token); err != nil {
		return err
	}
	if pass == nil {
		return st.park(src, rid, token, st.s.ParkTTL, false)
	}
	if st.Passes == nil {
		return ErrPass
	}
	if _, err := st.Passes.Check(pass); err != nil {
		return fmt.Errorf("%w: %w", ErrPass, err)
	}
	if err := st.park(src, rid, token, 0, true); err != nil { // room first: a park that cannot be spends nothing
		return err
	}
	gen, _, err := st.Passes.Spend(ctx, pass, rid)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPass, err)
	}
	err = st.park(src, rid, token, st.s.PlusParkTTL, false)
	_ = st.Passes.End(context.WithoutCancel(ctx), pass, rid, gen, 0, err == nil) // parked: spent for good; else released
	return err
}

// park parks rid's share for ttl (dry: only checks there is room). st.mu
// not held.
func (st *Store) park(src netip.Addr, rid RID, token Token, ttl time.Duration, dry bool) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.now()
	sh := st.live(rid, now)
	if sh == nil {
		if st.parks[src] >= st.s.PerSource || len(st.shares) >= st.s.Shares {
			st.sweep(now)
		}
		if st.parks[src] >= st.s.PerSource {
			return ErrSourceFull
		}
		if len(st.shares) >= st.s.Shares {
			return ErrFull
		}
		if dry {
			return nil
		}
		sh = &share{src: src, reqs: map[Contact]*request{}}
		st.shares[rid] = sh
		st.parks[src]++
	}
	if dry {
		return nil
	}
	sh.token = token
	if u := now.Add(ttl); u.After(sh.until) {
		sh.until = u
	}
	return nil
}

// Knock leaves a pending request, from src, for contact at rid's share
// and pushes the sender (a new request only: a duplicate keeps the one
// request and its expiry). It returns the request's expiry.
func (st *Store) Knock(ctx context.Context, src netip.Addr, rid RID, c Contact) (time.Time, error) {
	st.mu.Lock()
	now := st.now()
	if err := st.allow(connlimit.SourceKey(src), now); err != nil {
		st.mu.Unlock()
		return time.Time{}, err
	}
	sh := st.live(rid, now)
	if sh == nil {
		st.mu.Unlock()
		return time.Time{}, ErrNoShare
	}
	if r := sh.reqs[c]; r != nil {
		st.mu.Unlock()
		return r.until, nil
	}
	if sh.pending() >= st.s.Cap {
		st.mu.Unlock()
		return time.Time{}, ErrBusy
	}
	r := &request{until: now.Add(st.s.TTL), woken: make(chan struct{}), gone: make(chan struct{})}
	sh.reqs[c] = r
	token := sh.token
	st.mu.Unlock()
	if st.push != nil && token.Type != "" {
		// A failed push leaves the request: the sender sees it when it
		// next comes online.
		_ = st.push.Push(ctx, token)
	}
	return r.until, nil
}

// Wait blocks until contact's request at rid is answered (nil), gone
// (ErrGone: expired, revoked, never made), or ctx ends (ctx.Err(); the
// request stays: wait again).
func (st *Store) Wait(ctx context.Context, rid RID, c Contact) error {
	st.mu.Lock()
	var r *request
	if sh := st.live(rid, st.now()); sh != nil {
		r = sh.reqs[c]
	}
	st.mu.Unlock()
	if r == nil {
		return ErrGone
	}
	t := time.NewTimer(r.until.Sub(st.now()))
	defer t.Stop()
	select {
	case <-r.woken:
		return nil
	case <-r.gone:
		return ErrGone
	case <-t.C:
		return ErrGone
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Pending lists the contacts with a live request at rid's share.
func (st *Store) Pending(rid RID, proof []byte) ([]Contact, error) {
	if err := st.check(rid, proof); err != nil {
		return nil, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	sh := st.live(rid, st.now())
	if sh == nil {
		return nil, ErrNoShare
	}
	cs := make([]Contact, 0, len(sh.reqs))
	for c, r := range sh.reqs {
		if !r.answered {
			cs = append(cs, c)
		}
	}
	return cs, nil
}

// Answer wakes the receiver waiting on contact's live request at rid and
// takes the request out of Pending (a Wait that comes after the answer
// still returns nil until the request's expiry); ErrGone when there is
// none.
func (st *Store) Answer(rid RID, proof []byte, c Contact) error {
	if err := st.check(rid, proof); err != nil {
		return err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	sh := st.live(rid, st.now())
	if sh == nil {
		return ErrNoShare
	}
	r := sh.reqs[c]
	if r == nil || r.answered {
		return ErrGone
	}
	r.answered = true
	close(r.woken)
	return nil
}

// Revoke forgets rid's share and its requests (their waiters get
// ErrGone); revoking a share not parked is no error.
func (st *Store) Revoke(rid RID, proof []byte) error {
	if err := st.check(rid, proof); err != nil {
		return err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if sh := st.shares[rid]; sh != nil {
		st.drop(rid, sh)
	}
	return nil
}
