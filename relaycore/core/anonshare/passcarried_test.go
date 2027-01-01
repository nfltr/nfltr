// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/pluspass"
)

// carriedPass is a pass of 50 GB a share and the relays of one issuer.
type carriedPass struct {
	clk *clock
	is  *spy
	key pluspass.Key
	tok []byte
}

func newCarriedPass(t *testing.T) *carriedPass {
	clk := newClock()
	_, k, toks, is := passRelay(t, DefaultLimits, clk, 50_000_000_000, 1)
	s := newSpy(is)
	s.renews = make(chan error, 1000) // nobody reads them: a renewal every half Reserve
	return &carriedPass{clk: clk, is: s, key: k.Key, tok: toks[0]}
}

func (c *carriedPass) relay(t *testing.T) *Rendezvous {
	r, _ := bindRelay(c.clk)
	r.lim.Cap = DefaultLimits.Cap
	r.Passes = relayVerifier(t, c.clk, c.is, c.key)
	return r
}

// try opens the share with the pass at r and claims and binds it.
func (c *carriedPass) try(t *testing.T, r *Rendezvous) (s, rv *RelayEnd, leg BoundShare, err error) {
	t.Helper()
	o, err := r.OpenPass(KindShare, ipA, 40_000_000_000, c.tok, sh1, At{})
	if err != nil {
		return nil, nil, leg, err
	}
	rv, _, err = r.ClaimChannel(o.Channel, At{}, ipB)
	if err != nil {
		t.Fatal(err)
	}
	s = o.Mailbox.(*RelayEnd)
	confirm(t, s, rv)
	rid, proof := minted(t, bindHost)
	if err := s.Send(context.Background(), bindFrame(t, rid, proof)); err != nil {
		t.Fatal(err)
	}
	leg, ok := r.Bound(rid)
	if !ok {
		t.Fatal("not bound")
	}
	return s, rv, leg, nil
}

const legBytes = 200_000_000

// carry has the leg carry n bytes, or up to its refusal.
func carry(leg BoundShare, n int64) (done int64, err error) {
	for done < n {
		if _, err := leg.Take(legBytes); err != nil {
			return done, err
		}
		done += legBytes
	}
	return done, nil
}

func closeBox(s *RelayEnd, reason string) {
	_ = s.Send(context.Background(), Frame{FrameClose, []byte(reason)})
}

// TestPassNeverSaidFinished (spec/PlusPass.tla CarriedBound): a client that
// never says its transfer finished gets the pass back after every try, and
// no more than two of its caps out of it in all, over tries at two relays,
// whether a try ended in order or its relay died.
func TestPassNeverSaidFinished(t *testing.T) {
	t.Parallel()
	for name, dies := range map[string]bool{"closed": false, "relay died": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c := newCarriedPass(t)
				var total int64
				tries := 0
				for r := c.relay(t); ; r = c.relay(t) { // each try at another relay
					s, _, leg, err := c.try(t, r)
					if errors.Is(err, ErrPass) {
						break
					}
					if err != nil {
						t.Fatal(err)
					}
					n, _ := carry(leg, 30_000_000_000)
					total += n
					if tries++; tries > 9 {
						t.Fatal("the pass opens for ever")
					}
					if dies {
						c.clk.add(pluspass.IssuerLease + time.Second) // r is asked nothing more
						continue
					}
					closeBox(s, ReasonDone) // it lies: "done" is no word that the pass is used
					recv(t, c.is.ends, "end")
					synctest.Wait()
				}
				if bound := c.key.Bound(); total > bound || total < bound-int64(tries)*pluspass.Reserve-legBytes {
					t.Fatalf("relays carried %d under one pass in %d tries, want close to %d and never more", total, tries, bound)
				}
			})
		})
	}
}

// TestUsedEndsThePass (spec/PlusPass.tla EndShare, FailureKeepsPass): the
// sender's word that the transfer used the pass up spends it for good; the
// receiver's says nothing, and neither does a share that just ends.
func TestUsedEndsThePass(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		sender, receiver, spent bool
	}{"the sender says so": {true, false, true}, "the receiver says so": {false, true, false}, "nobody says so": {false, false, false}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				p := newCarriedPass(t)
				r := p.relay(t)
				s, rv, leg, err := p.try(t, r)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := carry(leg, 6_000_000_000); err != nil {
					t.Fatal(err)
				}
				for e, used := range map[*RelayEnd]bool{s: c.sender, rv: c.receiver} {
					rep := Report{Platform: "cli", Path: "relay", Reason: "no-route", Used: used}
					if err := e.Send(context.Background(), Frame{FrameReport, rep.encode()}); err != nil {
						t.Fatal(err)
					}
				}
				closeBox(s, ReasonDone)
				if used := recv(t, p.is.ends, "end"); used != c.spent {
					t.Fatalf("the issuer was told used %v, want %v", used, c.spent)
				}
				synctest.Wait()
				if _, _, _, err := p.try(t, r); errors.Is(err, ErrPass) != c.spent {
					t.Fatalf("the next share with the pass: %v, want it refused %v", err, c.spent)
				}
			})
		})
	}
}

// TestPassOneShareARelay: the share opened again with its pass at the relay
// that has it ends the first one, and what that carried is counted: a pass
// shown twice carries no more than once.
func TestPassOneShareARelay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newCarriedPass(t)
		r := c.relay(t)
		_, rv, first, err := c.try(t, r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := carry(first, 45_000_000_000); err != nil {
			t.Fatal(err)
		}
		_, _, second, err := c.try(t, r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := first.Take(legBytes); !errors.Is(err, errReplaced) {
			t.Fatalf("the first share's leg: %v, want it ended", err)
		}
		if _, err := rv.Recv(context.Background()); !errors.Is(err, errReplaced) {
			t.Fatalf("the first share's receiver: %v", err)
		}
		if _, err := carry(second, 40_000_000_000); err != nil {
			t.Fatal(err)
		}
		_, _, third, err := c.try(t, r)
		if err != nil {
			t.Fatal(err)
		}
		n, err := carry(third, 40_000_000_000)
		if !errors.Is(err, ErrBudget) || n > 15_000_000_000 {
			t.Fatalf("the third share carried %d and ended with %v; want the 15 GB left of the pass", n, err)
		}
	})
}

// TestBookedBeforeCarried (spec/PlusPass.tla Send, mutant carry-unbooked):
// with the issuer gone, a leg carries what is booked and waits; it carries
// nothing more, and the share ends once the relay's lease lapsed.
func TestBookedBeforeCarried(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newCarriedPass(t)
		c.is.renewErr = pluspass.ErrIssuerDown
		r := c.relay(t)
		_, _, leg, err := c.try(t, r)
		if err != nil {
			t.Fatal(err)
		}
		r.mu.Lock()
		leg.b.att = [2]int{1, 1} // both streams attached: not abandoned
		r.mu.Unlock()
		var clock sync.WaitGroup
		defer clock.Wait()
		clock.Go(func() { // of the relay's lease
			for range 2 * pluspass.RelayLease / time.Second {
				time.Sleep(time.Second)
				c.clk.add(time.Second)
			}
		})
		n, err := carry(leg, 6_000_000_000)
		if !errors.Is(err, errLeaseLost) || n > pluspass.Reserve {
			t.Fatalf("carried %d with the issuer gone and ended with %v; want at most the %d booked, and the lease lost", n, err, int64(pluspass.Reserve))
		}
	})
}
