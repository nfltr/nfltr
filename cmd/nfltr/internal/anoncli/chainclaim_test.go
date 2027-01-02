// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"

	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
)

// A receiver's --relay naming its own listed relay, with a code of
// another listed relay, claims through its own relay
// (anonshare.Client.ClaimVia: the relay carries the claim and the
// carrier to the code's relay, relay-core relaychain). A relay that does
// not chain answers ErrNoChain: the claim goes to the code's relay, and
// stderr says so.

// paths records the request paths a fake relay serves.
type paths struct {
	mu sync.Mutex
	p  []string
}

func (p *paths) seen(r *http.Request) { p.mu.Lock(); p.p = append(p.p, r.URL.Path); p.mu.Unlock() }
func (p *paths) String() string       { p.mu.Lock(); defer p.mu.Unlock(); return fmt.Sprint(p.p) }
func (p *paths) count(s string) (n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, x := range p.p {
		if x == s {
			n++
		}
	}
	return n
}

func (p *paths) has(s string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, x := range p.p {
		if x == s {
			return true
		}
	}
	return false
}

// chainPair starts the code's relay (id 3) and the receiver's own relay
// (id 7), both listed and pinned; chained: both chain.
func chainPair(t *testing.T, chained bool) (home, own *anonrelaytest.Relay, hp, op *paths) {
	t.Helper()
	home = newFakeRelay(t, anonshare.DefaultLimits)
	own = newFakeRelay(t, anonshare.DefaultLimits)
	hp, op = &paths{}, &paths{}
	home.Seen, own.Seen = hp.seen, op.seen
	l := relaylist.List{Seq: 1, Epoch: 1, Expires: time.Now().Add(24 * time.Hour), CodeRelayDigits: 2,
		Relays: []relaylist.Relay{rl(3, home.Host, 1), rl(7, own.Host, 1)}}
	t.Cleanup(tenv(t).useList(l))
	if chained {
		anonrelaytest.Chain(t, func() relaylist.List { return l }, map[int]*anonrelaytest.Relay{3: home, 7: own})
	}
	return home, own, hp, op
}

// simChainPair is chainPair(t, true) on t's in-memory network (simRelay),
// for a test in a synctest bubble: the chain's list pins each relay's
// identity key (its legs check them), t's list does not (simList).
func simChainPair(t *testing.T) (home, own *anonrelaytest.Relay, hp, op *paths) {
	t.Helper()
	home = simRelay(t, "r3.sim", anonshare.DefaultLimits, nil)
	own = simRelay(t, "r7.sim", anonshare.DefaultLimits, nil)
	hp, op = &paths{}, &paths{}
	home.Seen, own.Seen = hp.seen, op.seen
	h, o := simList(home, 3).Relays[0], simList(own, 7).Relays[0]
	l := relaylist.List{Seq: 1, Epoch: 1, Expires: time.Now().Add(24 * time.Hour), CodeRelayDigits: 2, Relays: []relaylist.Relay{h, o}}
	t.Cleanup(tenv(t).useList(l))
	pinned := l
	h.Pin, o.Pin = home.IDPin(), own.IDPin()
	pinned.Relays = []relaylist.Relay{h, o}
	anonrelaytest.Chain(t, func() relaylist.List { return pinned }, map[int]*anonrelaytest.Relay{3: home, 7: own})
	return home, own, hp, op
}

// receiveVia shares tree(t) at home and receives it with --relay own;
// the receiver's stderr.
func receiveVia(t *testing.T, home, own *anonrelaytest.Relay) string {
	t.Helper()
	src := tree(t)
	s, code, _, sdone := startSend(t, []string{"--relay", home.Host, src}, false)
	if !codeAt(code, 3) {
		t.Fatalf("code %q, want one on relay 3: %s%s", code, s.out, s.err)
	}
	to := t.TempDir()
	r := newTerm(t, "", false)
	if c := receiveCmd([]string{"--relay", own.Host, "--yes", "--to", to, code}, r.io); c != 0 {
		t.Fatalf("receive %d: %s%s", c, r.out, r.err)
	}
	if c := wait(t, sdone); c != 0 {
		t.Fatalf("send %d: %s%s", c, s.out, s.err)
	}
	same(t, src, filepath.Join(to, "photos"))
	return r.err.String()
}

// TestReceiveUnlistedRelayClaimsThere: a --relay on no list (a lab) is
// claimed at as before: no chain try, and never the list's relay (a
// fallback there would reach a relay the receiver did not name).
func TestReceiveUnlistedRelayClaimsThere(t *testing.T) {
	t.Parallel()
	home, own, hp, op := chainPair(t, false)
	t.Cleanup(tenv(t).useList(relaylist.List{Seq: 2, Epoch: 1, Expires: time.Now().Add(24 * time.Hour), CodeRelayDigits: 2,
		Relays: []relaylist.Relay{rl(3, home.Host, 1)}}))
	src := tree(t)
	s, code, _, _ := startSend(t, []string{"--relay", home.Host, src}, false)
	defer s.cancel()
	r := newTerm(t, "", false)
	if c := receiveCmd([]string{"--relay", own.Host, "--yes", "--to", t.TempDir(), code}, r.io); c != 1 || !strings.Contains(r.err.String(), "already used or is wrong") {
		t.Fatalf("receive %d: %s%s", c, r.out, r.err)
	}
	if op.has("/s/v1/chain") || !op.has("/s/v1/claim") || hp.has("/s/v1/claim") {
		t.Fatalf("own %v, home %v: want the claim at own only", op, hp)
	}
}

// TestListedRelayIsTheListsWord: a chained claim's carrier may move to the
// relay the held list names for the code's id, at its address and under its
// pin; an id on no list, or another split of the digits, names none.
func TestListedRelayIsTheListsWord(t *testing.T) {
	t.Parallel()
	r := rl(3, "r3.example", 1)
	r.Pin = relaylist.FerryR1Pin
	ctx := tctx(t)
	t.Cleanup(tenv(t).useList(relaylist.List{Seq: 1, Epoch: 1, Expires: time.Now().Add(24 * time.Hour), CodeRelayDigits: 2, Relays: []relaylist.Relay{r}}))
	base, pin, ok := listedRelay(ctx, anonshare.At{Relay: 3, Digits: 2})
	if !ok || base != "https://r3.example" || pin != relaylist.FerryR1Pin {
		t.Errorf("relay 3 is %q pinned %q (%v), want the list's https://r3.example and its pin", base, pin, ok)
	}
	for _, at := range []anonshare.At{{Relay: 98, Digits: 2}, {Relay: 3, Digits: 5}} {
		if base, _, ok := listedRelay(ctx, at); ok {
			t.Errorf("%+v names %q, want none", at, base)
		}
	}
}
