// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaychain

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/pluspass"
)

type passStore struct{}

func (passStore) Purchase(_ context.Context, product, token string) (pluspass.Purchase, error) {
	return pluspass.Purchase{ID: token, Product: product, Active: true, Ends: time.Now().Add(30 * 24 * time.Hour)}, nil
}

// TestChainPassSpentOnce (spec/AnonChain PassSpentOnce): a Plus pass is
// spent at the issuer once, at the open: the chained claim carries none,
// the sender's retry of the same share at another relay is ErrHeld while
// home holds the lease and spends nothing, and the pass opens
// no other share.
func TestChainPassSpentOnce(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
	home, entry := rs[1], rs[0]
	k, err := pluspass.NewSignKey("plus", 1, time.Now().Add(30*24*time.Hour), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	l, _ := pluspass.OpenLedger("")
	is := pluspass.NewIssuer(map[string]pluspass.Store{"play": passStore{}}, map[string]map[string]string{"play": {"plus": "plus"}}, l, map[string]int{"plus": 20}, k)
	blinded, ps, err := pluspass.Request(k.Key, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, sigs, err := is.Issue(context.Background(), "play", "plus", "order-1", k.Key.ID(), blinded)
	if err != nil {
		t.Fatal(err)
	}
	pass, err := ps[0].Finalize(sigs[0])
	if err != nil {
		t.Fatal(err)
	}
	spent, _ := pluspass.OpenSpent("")
	if err := is.UseSpent(spent); err != nil {
		t.Fatal(err)
	}
	for _, r := range rs { // every listed relay takes passes, spending at the one issuer
		v, err := pluspass.NewVerifier([]pluspass.Key{k.Key}, is)
		if err != nil {
			t.Fatal(err)
		}
		r.rv.Passes = v
	}
	ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	share := [16]byte{9}
	o, err := home.cl.OpenPass(ctx, anonshare.KindShare, 0, pass, share)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Mailbox.(*anonshare.HTTPMailbox).Close()
	mb, _, err := via(entry, home.id).ClaimVia(ctx, o.Channel)
	if err != nil {
		t.Fatal(err)
	}
	defer mb.Close()
	if _, err := entry.cl.OpenPass(ctx, anonshare.KindShare, 0, pass, share); !errors.Is(err, anonshare.ErrHeld) { // the sender's retry of the share at another relay
		t.Fatalf("the same share's retry at another relay while home holds it: %v, want ErrHeld (the holder lease; nothing spent)", err)
	}
	if _, err := entry.cl.OpenPass(ctx, anonshare.KindShare, 0, pass, [16]byte{10}); !errors.Is(err, anonshare.ErrPass) {
		t.Fatalf("the pass on another share: %v, want ErrPass", err)
	}
	if n := spent.Len(k.Key.ID()); n != 1 {
		t.Fatalf("the issuer's spent set holds %d spends of the pass, want 1", n)
	}
}
