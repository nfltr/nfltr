// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/proto/wire/carriage"
)

const bindHost = "relay.example"

// minted is a fresh nf1 address at host and its registration proof
// (The sender mints after CPace).
func minted(t *testing.T, host string) ([capaddr.RIDSize]byte, []byte) {
	t.Helper()
	pk, sk, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	a, err := capaddr.New(host, spki)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capaddr.RegistrationProof(sk, a)
	if err != nil {
		t.Fatal(err)
	}
	return a.RID, proof
}

// bindFrame is the BIND of rid with proof.
func bindFrame(t *testing.T, rid [capaddr.RIDSize]byte, proof []byte) Frame {
	t.Helper()
	set, err := carriage.Encode([]carriage.Token{{Type: carriage.NF1Bind, Bytes: append(rid[:], proof...)}})
	if err != nil {
		t.Fatal(err)
	}
	return Frame{Kind: FrameBind, Body: set}
}

// bindRelay is a rendezvous on clk for bindHost whose unbinds are counted
// by rid.
func bindRelay(clk *clock) (*Rendezvous, map[[capaddr.RIDSize]byte]int) {
	r := NewRendezvous(testLimits, clk.now)
	r.NF1Hosts = []string{bindHost}
	unbound := map[[capaddr.RIDSize]byte]int{}
	r.OnUnbind = func(rid [capaddr.RIDSize]byte) { unbound[rid]++ } // r.mu held: no lock of its own
	return r, unbound
}

// unbinds is how many times rid was unbound (under r's lock, as OnUnbind runs).
func unbinds(r *Rendezvous, unbound map[[capaddr.RIDSize]byte]int, rid [capaddr.RIDSize]byte) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return unbound[rid]
}

// TestBindThenBound (W2): the sender's BIND binds the rid to its box, is
// never forwarded to the receiver, and the sender's CLOSE unbinds it once.
func TestBindThenBound(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r, unbound := bindRelay(newClock())
		s, rv := paired(t, r)
		rid, proof := minted(t, bindHost)
		if err := s.Send(context.Background(), bindFrame(t, rid, proof)); err != nil {
			t.Fatal(err)
		}
		if _, ok := r.Bound(rid); !ok {
			t.Fatal("the rid is not bound after the BIND")
		}
		ctx, cancel := short()
		defer cancel()
		if f, err := rv.Recv(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("the receiver got %v %v: a BIND is never forwarded", f.Kind, err)
		}
		if err := s.Send(context.Background(), Frame{FrameClose, []byte(ReasonDone)}); err != nil {
			t.Fatal(err)
		}
		if _, ok := r.Bound(rid); ok {
			t.Fatal("the rid outlived its box's CLOSE")
		}
		if _, err := rv.Recv(context.Background()); err != nil { // the CLOSE: the box is freed
			t.Fatal(err)
		}
		if n := unbinds(r, unbound, rid); n != 1 {
			t.Fatalf("OnUnbind called %d times, want once", n)
		}
	})
}

// TestBindRefused (W2): a BIND from the receiver, before the claim, or a
// second one ends the box as a frame out of order; one whose proof is not
// for this relay ends it with reason "bind". Nothing stays bound.
func TestBindRefused(t *testing.T) {
	t.Parallel()
	bg := context.Background()
	t.Run("receiver", func(t *testing.T) {
		t.Parallel()
		r, _ := bindRelay(newClock())
		_, rv := paired(t, r)
		rid, proof := minted(t, bindHost)
		if err := rv.Send(bg, bindFrame(t, rid, proof)); !errors.Is(err, errFrame) {
			t.Fatalf("the receiver's BIND: %v, want refused", err)
		}
		if _, ok := r.Bound(rid); ok || r.Len() != 0 {
			t.Fatal("the receiver's BIND bound the rid or left the box")
		}
	})
	t.Run("unclaimed", func(t *testing.T) {
		t.Parallel()
		r, _ := bindRelay(newClock())
		o, err := r.Open(KindShare, ipA, 0)
		if err != nil {
			t.Fatal(err)
		}
		rid, proof := minted(t, bindHost)
		if err := o.Mailbox.Send(bg, bindFrame(t, rid, proof)); !errors.Is(err, errFrame) {
			t.Fatalf("a BIND before the claim: %v, want refused", err)
		}
		if _, ok := r.Bound(rid); ok {
			t.Fatal("a BIND before the claim bound the rid")
		}
	})
	t.Run("second", func(t *testing.T) {
		t.Parallel()
		r, unbound := bindRelay(newClock())
		s, _ := paired(t, r)
		rid, proof := minted(t, bindHost)
		if err := s.Send(bg, bindFrame(t, rid, proof)); err != nil {
			t.Fatal(err)
		}
		rid2, proof2 := minted(t, bindHost)
		if err := s.Send(bg, bindFrame(t, rid2, proof2)); !errors.Is(err, errFrame) {
			t.Fatalf("a second BIND: %v, want refused", err)
		}
		_, ok := r.Bound(rid)
		_, ok2 := r.Bound(rid2)
		if ok || ok2 || unbinds(r, unbound, rid) != 1 || unbinds(r, unbound, rid2) != 0 {
			t.Fatalf("after a second BIND: bound %v %v, unbinds %d %d; want none bound, the first unbound once", ok, ok2, unbinds(r, unbound, rid), unbinds(r, unbound, rid2))
		}
	})
	t.Run("bad proof", func(t *testing.T) {
		t.Parallel()
		r, unbound := bindRelay(newClock())
		s, rv := paired(t, r)
		rid, proof := minted(t, "other.example")
		if err := s.Send(bg, bindFrame(t, rid, proof)); !errors.Is(err, errBind) {
			t.Fatalf("a BIND for another relay: %v, want errBind", err)
		}
		if _, err := rv.Recv(bg); !errors.Is(err, errBind) {
			t.Fatalf("the receiver after a bad BIND: %v, want the box ended (bind)", err)
		}
		if _, ok := r.Bound(rid); ok || unbinds(r, unbound, rid) != 0 {
			t.Fatal("a bad BIND bound the rid")
		}
	})
}

// TestBoundBoxEndUnbinds (W5): the box's end by its life, or by its
// share's budget spent by the nf1 relayed bytes Take counts, unbinds its
// rid once.
func TestBoundBoxEndUnbinds(t *testing.T) {
	t.Parallel()
	t.Run("expiry", func(t *testing.T) {
		t.Parallel()
		clk := newClock()
		r, unbound := bindRelay(clk)
		s, _ := paired(t, r)
		rid, proof := minted(t, bindHost)
		if err := s.Send(context.Background(), bindFrame(t, rid, proof)); err != nil {
			t.Fatal(err)
		}
		clk.add(claimedLife + time.Second)
		r.Sweep()
		r.Sweep()
		if _, ok := r.Bound(rid); ok || unbinds(r, unbound, rid) != 1 {
			t.Fatalf("after the box's life: bound %v, %d unbinds; want unbound once", ok, unbinds(r, unbound, rid))
		}
	})
	t.Run("cap", func(t *testing.T) {
		t.Parallel()
		r, unbound := bindRelay(newClock())
		s, rv := paired(t, r)
		rid, proof := minted(t, bindHost)
		if err := s.Send(context.Background(), bindFrame(t, rid, proof)); err != nil {
			t.Fatal(err)
		}
		bs, ok := r.Bound(rid)
		if !ok {
			t.Fatal("not bound")
		}
		if _, err := bs.Take(1 << 20); err != nil {
			t.Fatalf("1 MiB of the share's 1 GiB: %v", err)
		}
		if _, err := bs.Take(int(testLimits.Cap)); !errors.Is(err, ErrBudget) {
			t.Fatalf("past the share's cap: %v, want ErrBudget", err)
		}
		if _, err := rv.Recv(context.Background()); !errors.Is(err, ErrBudget) {
			t.Fatalf("the receiver past the cap: %v, want ErrBudget", err)
		}
		if _, err := bs.Take(1); err == nil {
			t.Fatal("an ended share took more bytes")
		}
		if _, ok := r.Bound(rid); ok || unbinds(r, unbound, rid) != 1 {
			t.Fatal("the cap's end left the rid bound or unbound it more than once")
		}
	})
}

// TestHTTPMailboxBind (W2): Bind returns at the relay's NoticeBound; a
// receiver's Bind gets the box's end; a sender's with a proof for another
// relay gets the end too.
func TestHTTPMailboxBind(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		host string
		recv bool
		ok   bool
	}{{"ok", bindHost, false, true}, {"receiver", bindHost, true, false}, {"bad proof", "other.example", false, false}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				rv, cl := memRelay(t, testLimits)
				rv.NF1Hosts = []string{bindHost}
				snd, rcv := pairOverHTTP(t, cl)
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				rid, proof := minted(t, c.host)
				mb := snd
				if c.recv {
					mb = rcv
				}
				err := mb.Bind(ctx, rid, proof)
				if _, bound := rv.Bound(rid); (err == nil) != c.ok || bound != c.ok {
					t.Fatalf("Bind: %v, bound %v; want ok %v", err, bound, c.ok)
				}
				if !c.ok && errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("Bind: %v, want the box's end", err)
				}
			})
		})
	}
}

// TestAddressNeverAheadOfItsBind: a sender that sends its address right
// behind the BIND (BindAhead): the receiver never gets one that the relay did
// not bind, with a bind that does not hold, with the carrier cut between the
// two, and on a carrier that resumes or does not.
func TestAddressNeverAheadOfItsBind(t *testing.T) {
	t.Parallel()
	for _, host := range []string{bindHost, "other.example"} {
		for _, resumes := range []bool{true, false} {
			for _, cut := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/resumes=%v/cut=%v", host, resumes, cut), func(t *testing.T) {
					t.Parallel()
					synctest.Test(t, func(t *testing.T) {
						rv, cl := memRelay(t, testLimits)
						rv.NF1Hosts, rv.Drain = []string{bindHost}, resumes
						snd, rcv := pairOverHTTP(t, cl)
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
						defer cancel()
						rid, proof := minted(t, host)
						err := snd.BindAhead(ctx, rid, proof)
						if snd.bindKept.Load() != resumes {
							t.Fatalf("the carrier resumes: %v", !resumes)
						}
						if cut {
							snd.cmu.Lock()
							c := snd.cur
							snd.cmu.Unlock()
							if c != nil {
								c.kill()
							}
						}
						if err == nil {
							err = snd.Send(ctx, Frame{FrameAddress, []byte("sealed")})
						}
						if err != nil && host == bindHost {
							t.Fatal(err)
						}
						f, err := rcv.Recv(ctx)
						_, bound := rv.Bound(rid)
						got := err == nil && f.Kind == FrameAddress
						if got && !bound {
							t.Fatal("the receiver has an address the relay did not bind")
						}
						if cut && !resumes { // the cut may lose the address itself: the receiver's claim then ends (share.ErrNoProgress)
							return
						}
						if got != (host == bindHost) || errors.Is(err, context.DeadlineExceeded) {
							t.Fatalf("the receiver read %v, %v; bound %v", f.Kind, err, bound)
						}
					})
				})
			}
		}
	}
}
