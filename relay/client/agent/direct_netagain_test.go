// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// watchedDropRig is a dropRig whose client watches a fake monitor.
func watchedDropRig(t *testing.T, bound time.Duration) (*directRig, *dropConn, func() []punchAttempt, fakeNetMonitor) {
	r, drop, attempts := dropRig(t, bound, rigMem)
	mon := fakeNetMonitor{newNetSignal()}
	r.d.cfg.NetMonitor, r.d.watched = mon, make(chan struct{})
	go r.d.watch(mon.Changes())
	d := r.d
	t.Cleanup(func() { _ = mon.Close(); <-d.watched })
	return r, drop, attempts, mon
}

// failRounds waits for n rounds of a session that nobody answered.
func failRounds(t *testing.T, events <-chan PathEvent, n int) {
	t.Helper()
	for i := range n {
		if e := nextPath(t, events, 11*time.Minute); e.Path != PathRelayed || e.Reason != ReasonNoAnswer {
			t.Fatalf("round %d: %+v", i+1, e)
		}
	}
}

// TestDirectNetChangeStartsTheNextRound: a network change after a failed
// round starts the next one at once, not at the end of the pair's backoff
// (spec/PunchAgain.tla Prompt): 3 s after the first, second or third round
// failed, the network lets a direct path through and changes.
func TestDirectNetChangeStartsTheNextRound(t *testing.T) {
	t.Parallel()
	for failed := 1; failed <= len(directBackoff); failed++ {
		t.Run(fmt.Sprintf("%d failed", failed), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r, drop, _, mon := watchedDropRig(t, 5*time.Second)
				drop.drop.Store(true)
				_, tc, events := r.session(t)
				go func() { _, _ = tc.Write([]byte("x")) }()
				failRounds(t, events, failed)
				pause(3 * time.Second)
				drop.drop.Store(false)
				start := time.Now()
				mon.fire()
				e := nextPath(t, events, 11*time.Minute)
				took := time.Since(start)
				t.Logf("here, after round %d: %s %.2f s after the change", failed, e.Path, took.Seconds())
				if e.Path != PathDirect || took > time.Second {
					t.Fatalf("after %d failed rounds: %+v %v after the change, want direct within 1 s", failed, e, took)
				}
			})
		})
	}
}

// TestDirectAgentsNetChangeStartsTheNextRound: the agent's network changes
// after a failed round: its probes, sent again from there, start the
// client's next round, though nothing changed at the client
// (spec/PunchAgain.tla Change "heard").
func TestDirectAgentsNetChangeStartsTheNextRound(t *testing.T) {
	t.Parallel()
	for failed := 1; failed <= len(directBackoff); failed++ {
		t.Run(fmt.Sprintf("%d failed", failed), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r, drop, _, _ := watchedDropRig(t, 5*time.Second)
				drop.drop.Store(true)
				_, tc, events := r.session(t)
				go func() { _, _ = tc.Write([]byte("x")) }()
				failRounds(t, events, failed)
				pause(3 * time.Second)
				drop.drop.Store(false)
				start := time.Now()
				d := r.l.targets.services.direct
				d.watches.mu.Lock()
				d.watches.by = nil // the probes alone: no client is told in words (direct_word.go)
				d.watches.mu.Unlock()
				d.netChanged()
				e := nextPath(t, events, 11*time.Minute)
				took := time.Since(start)
				t.Logf("other end, after round %d: %s %.2f s after the change", failed, e.Path, took.Seconds())
				if e.Path != PathDirect || took > time.Second {
					t.Fatalf("after %d failed rounds: %+v %v after the agent's change, want direct within 1 s", failed, e, took)
				}
			})
		})
	}
}

// TestDirectNetChangeStormBounded: both ends' networks change ten times a
// second for 30 s, and the relay opens no control session, so every round
// ends as it begins: the rounds start netRepunch apart, one at a time
// (spec/PunchAgain.tla StormBounded, OneRound). With the relay back but
// nobody answering, a storm starts no round beside the one that runs.
func TestDirectNetChangeStormBounded(t *testing.T) {
	t.Parallel()
	for _, withheld := range []bool{true, false} {
		t.Run(fmt.Sprintf("withheld %v", withheld), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r, drop, attempts, mon := watchedDropRig(t, 5*time.Second)
				drop.drop.Store(true)
				var starts []time.Time
				if withheld {
					r.d.cfg.Relayed = func(context.Context, string) (net.Conn, error) { return nil, errors.New("no control session") }
				}
				was := r.d.attempted
				var mu sync.Mutex
				r.d.attempted = func(a punchAttempt) {
					was(a)
					if a.n == 1 {
						mu.Lock()
						starts = append(starts, time.Now())
						mu.Unlock()
					}
				}
				_, tc, _ := r.session(t)
				go func() { _, _ = tc.Write([]byte("x")) }()
				for range 300 {
					mon.fire()
					r.l.targets.services.direct.netChanged()
					pause(100 * time.Millisecond)
				}
				mu.Lock()
				defer mu.Unlock()
				for i := 1; i < len(starts); i++ {
					if d := starts[i].Sub(starts[i-1]); d < netRepunch {
						t.Fatalf("a round %v after the one before, want %v at least", d, netRepunch)
					}
				}
				most, least := 16, 14 // 30 s, netRepunch apart
				if !withheld {
					most, least = 3, 2 // three attempts of 5 s each
				}
				if n := len(starts); n > most || n < least {
					t.Fatalf("%d rounds in 30 s of changes, want %d to %d (%d attempts)", n, least, most, len(attempts()))
				}
			})
		})
	}
}

// TestDirectNetChangeDuringARoundThatWins: a change that comes while a
// round runs leaves the session a wake; the round wins, and the session
// takes the wake on its direct path: it stays there, no stream opened and
// no round begun for it (spec/PunchAgain.tla DirectStays).
func TestDirectNetChangeDuringARoundThatWins(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, drop, attempts, mon := watchedDropRig(t, 5*time.Second)
		drop.drop.Store(true)
		ds, tc, events := r.session(t)
		go func() { _, _ = tc.Write([]byte("x")) }()
		epoch := ds.c.Epoch()
		pause(6 * time.Second) // the round's second attempt dials
		mon.fire()
		pause(time.Second)
		drop.drop.Store(false)
		if e := nextPath(t, events, 10*time.Second); e.Path != PathDirect {
			t.Fatalf("%+v, want direct", e)
		}
		n := len(attempts())
		r.l.targets.services.direct.netChanged()
		mon.fire()
		pause(30 * time.Second)
		if moves := ds.c.Epoch() - epoch; moves != 1 || ds.Path() != PathDirect || len(attempts()) != n {
			t.Fatalf("%d moves, on %s after %d attempts, want one, on direct after %d", moves, ds.Path(), len(attempts()), n)
		}
	})
}

// TestAskedPunchesKeepOneAClient: an agent probes the newest exchange of
// each client only, the newest first: of a client's attempts, whatever slow
// candidates each knew, one; two clients at one private address, two.
func TestAskedPunchesKeepOneAClient(t *testing.T) {
	t.Parallel()
	as := func(ss ...string) (out []netip.AddrPort) {
		for _, s := range ss {
			out = append(out, netip.MustParseAddrPort(s))
		}
		return out
	}
	const lan = "192.168.1.2:1000"
	var q askedPunches
	q.add("", []byte("1"), as(lan)).add(as("198.51.100.1:5")[0])
	q.add("", []byte("2"), as(lan))                   // its retry, the address check not yet in
	q.add("", []byte("3"), as(lan, "198.51.100.1:5")) // and the next
	q.add("", []byte("4"), as(lan, "198.51.100.2:7")) // another household's device
	q.add("cert", []byte("5"), as(lan))               // an organisation's machine
	q.add("", nil, as(lan))                           // no tag: no probe a client would know
	var got []string
	for _, a := range q.live() {
		got = append(got, string(a.tag))
	}
	if !slices.Equal(got, []string{"5", "4", "3"}) {
		t.Fatalf("kept %v, want 5, 4, 3", got)
	}
	for i := range 2 * askedMax {
		q.add(fmt.Sprint(i), []byte{byte(i)}, as(lan))
	}
	if l := q.live(); len(l) != askedMax || l[0].tag[0] != 2*askedMax-1 {
		t.Fatalf("%d kept, the first %d, want %d from the newest", len(l), l[0].tag[0], askedMax)
	}
}

// TestDirectNetChangeFirstBackoffAgain: the first round a changed network
// fails is its first: the next comes 20 s later, though three rounds failed
// on the network before (spec/PunchAgain.tla FreshBackoff).
func TestDirectNetChangeFirstBackoffAgain(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, drop, _, mon := watchedDropRig(t, 5*time.Second)
		drop.drop.Store(true)
		_, tc, events := r.session(t)
		go func() { _, _ = tc.Write([]byte("x")) }()
		failRounds(t, events, 3)
		pause(3 * time.Second)
		mon.fire()
		failRounds(t, events, 1)
		start := time.Now()
		failRounds(t, events, 1)
		if took, want := time.Since(start), directBackoff[0]+3*5*time.Second; took < want-time.Second || took > want+time.Second {
			t.Fatalf("the round after the new network's first ended %v after it, want %v", took, want)
		}
	})
}

// TestDirectNetChangeForgetsTheNAT: a change drops what each end measured of
// its NAT, or a round on the new network would end early on the old one's
// kind (spec/PunchAgain.tla GivesUpOnlyHere).
func TestDirectNetChangeForgetsTheNAT(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, _, _, _ := watchedDropRig(t, 5*time.Second)
		d := r.l.targets.services.direct
		for _, ep := range []*DirectEndpoint{r.d.ep, d.ep} {
			ep.edm.Store(edmHard)
			ep.lastQAD.Store(&netip.AddrPort{})
		}
		r.d.netChanged()
		d.netChanged()
		for _, ep := range []*DirectEndpoint{r.d.ep, d.ep} {
			if ep.edmOf() != nil || ep.lastQAD.Load() != nil {
				t.Errorf("the old network's NAT kept: hard %v, seen from %v", ep.edmOf(), ep.lastQAD.Load())
			}
		}
	})
}

// TestAgentTellsItsDirectPathsOfANetChange: the agent's monitor reaches its
// direct paths' clients, whether or not a connection to the relay went with
// the change.
func TestAgentTellsItsDirectPathsOfANetChange(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, drop, _, _ := watchedDropRig(t, 5*time.Second)
		mon := fakeNetMonitor{newNetSignal()}
		a := &agent{netMonitor: func() (NetMonitor, error) { return mon, nil },
			hostAddrs: func() ([]netip.Addr, error) { return nil, errors.New("no list") }}
		a.direct.Store(r.l.targets.services.direct)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a.watchNet(ctx)
		drop.drop.Store(true)
		_, tc, events := r.session(t)
		go func() { _, _ = tc.Write([]byte("x")) }()
		failRounds(t, events, 1)
		pause(3 * time.Second)
		drop.drop.Store(false)
		mon.fire()
		if e := nextPath(t, events, time.Second); e.Path != PathDirect {
			t.Fatalf("%+v, want direct", e)
		}
	})
}
