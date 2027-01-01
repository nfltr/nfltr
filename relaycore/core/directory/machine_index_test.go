// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package directory

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/identity"
)

// TestMachineAgentsIndex: a machine's set follows its agents' records,
// however each was written (a session's claim, SetIP) and ended (a delete,
// a replica that died); another machine's agents, and an agent of no
// machine, are never in it.
func TestMachineAgentsIndex(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mc := NewMemoryCache()
	inv, _ := podInventory("10.0.0.1", mc, time.Second, "127.0.0.1", GetDispatcherCacheKey)
	store := inv.(SessionStore)
	const m, other = identity.MachineID("m-aaaaaaaaaaaaaaaaaaaaaaaaaa"), identity.MachineID("m-bbbbbbbbbbbbbbbbbbbbbbbbbb")
	want := func(what string, agents ...string) {
		t.Helper()
		got, err := inv.(MachineIndex).MachineAgents(ctx, m)
		slices.Sort(got)
		if err != nil || !slices.Equal(got, agents) {
			t.Fatalf("%s: %v, %v; want %v", what, got, err, agents)
		}
	}
	web, db, set := string(m)+"-web", string(m)+"-db", string(m)+"-set"
	s, err := store.ClaimSession(ctx, web, Session{Since: time.Now()}, nil, nil, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{db, string(other) + "-web", "plain"} {
		if _, err := store.ClaimSession(ctx, id, Session{Since: time.Now()}, nil, nil, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	if err := inv.SetIP(ctx, set, time.Minute); err != nil {
		t.Fatal(err)
	}
	want("three agents", db, set, web)
	if err := store.(interface {
		DeleteSession(context.Context, string, Session) error
	}).DeleteSession(ctx, web, s); err != nil {
		t.Fatal(err)
	}
	if err := inv.DeleteIPs(ctx, set); err != nil {
		t.Fatal(err)
	}
	want("two left", db)
	if _, err := mc.Del(ctx, GetDispatcherCacheKey(db)); err != nil { // its replica died: no delete
		t.Fatal(err)
	}
	want("its replica died")
	if left, _ := mc.SInter(ctx, inv.(*ipInventory).machineKey(m)); len(left) != 0 {
		t.Fatalf("the machine's set still holds %v", left)
	}
}
