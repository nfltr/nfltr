// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"context"
	"errors"
	"testing"
)

func TestLiveCutEndsOnlyTheSubjectsConnections(t *testing.T) {
	var l Live
	a1 := l.hold(t.Context(), "alice", Principal{})
	a2 := l.hold(t.Context(), "alice", Principal{})
	b := l.hold(t.Context(), "bob", Principal{})
	defer b.Release()
	if n := l.Held("alice"); n != 2 {
		t.Fatalf("alice holds %d, want 2", n)
	}
	if n := l.Cut("alice", ErrRevoked); n != 2 {
		t.Fatalf("cut %d, want 2", n)
	}
	for _, ctx := range []context.Context{a1, a2} {
		if !errors.Is(context.Cause(ctx), ErrRevoked) {
			t.Fatalf("alice's connection: cause %v, want ErrRevoked", context.Cause(ctx))
		}
	}
	if b.Err() != nil || l.Held("bob") != 1 {
		t.Fatalf("bob's connection ended with alice's: %v", b.Err())
	}
	a1.Release() // a release after the cut is harmless
	if l.Cut("alice", ErrRevoked) != 0 {
		t.Fatal("a cut subject holds nothing")
	}
}

func TestLiveReleaseForgets(t *testing.T) {
	var l Live
	h := l.hold(t.Context(), "alice", Principal{Owner: "o"})
	if p, _ := FromContext(h); p.Owner != "o" {
		t.Fatalf("a held context carries its principal: %+v", p)
	}
	h.Release()
	if l.Held("alice") != 0 || h.Err() == nil {
		t.Fatalf("released: held %d, ctx %v", l.Held("alice"), h.Err())
	}
}

// TestHoldAgainOutlivesItsConnection: what outlives a held connection
// (an agent link in its resume grace) holds its credential again: the
// connection's end leaves it, its credential's Cut ends it, a Cut since
// its principal was read ends it at once, and without a hold it is none.
func TestHoldAgainOutlivesItsConnection(t *testing.T) {
	a := NewAuthenticator("p")
	p := Principal{Provider: "p", Subject: "alice"}
	conn := a.Hold(t.Context(), p)
	again, ok := HoldAgain(t.Context(), context.WithValue(conn, struct{}{}, 0))
	if !ok {
		t.Fatal("no hold again of a held connection's child")
	}
	conn.Release()
	if again.Err() != nil || a.Held(p.Key()) != 1 {
		t.Fatalf("the connection's end ended its hold again: %v", again.Err())
	}
	a.Revoke(p.Key())
	if !errors.Is(context.Cause(again), ErrRevoked) {
		t.Fatalf("hold again after the cut: cause %v, want ErrRevoked", context.Cause(again))
	}
	late, _ := HoldAgain(t.Context(), conn) // its principal was read before the cut
	defer late.Release()
	if !errors.Is(context.Cause(late), ErrRevoked) {
		t.Fatalf("hold again after a cut: cause %v, want ErrRevoked at once", context.Cause(late))
	}
	if _, ok := HoldAgain(t.Context(), t.Context()); ok {
		t.Error("a hold again of a connection no hold covers")
	}
}
