// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"github.com/nfltr/nfltr/relaycore/core/session/sessiontest/fake"
	"testing"
	"time"

	"github.com/spf13/viper"

	"github.com/nfltr/nfltr/relaycore/core/directory"
)

// An agent's owner reaches every replica through its directory record: the
// agent connects to replica B (its principal names owner "keys:<ref>"),
// replica A, which never saw its connection, reads the owner from the
// record, and reach follows it. A record that names no owner is reached
// by nobody (the hard cut: no namespace fallback).
func TestAgentOwnerReachesAnotherReplicaThroughItsRecord(t *testing.T) {
	//serial: the pod IP and relay config it sets are process-wide (directory.GetPodIP reads the environment; viper)
	viper.Set("pod_ip.env_var", "TEST_POD_IP") // records name a pod
	t.Cleanup(func() { viper.Set("pod_ip.env_var", "") })
	t.Setenv("TEST_POD_IP", "10.0.0.2")
	mc := directory.NewMemoryCache()
	shared := func(d *Dispatcher) {
		d.IPInventory, _ = directory.NewIPInventory(fake.TestLogger(), mc, time.Second, "127.0.0.1", directory.GetDispatcherCacheKey)
		d.StreamerIPInventory, _ = directory.NewIPInventory(fake.TestLogger(), mc, time.Second, "127.0.0.1", directory.GetStreamerCacheKey)
	}
	a, cancelA := newTestDispatcher(t)
	defer cancelA()
	b, cancelB := newTestDispatcher(t)
	defer cancelB()
	shared(a)
	shared(b)
	a.SingleTenant, b.SingleTenant = false, false
	a.Policy, b.Policy = AccountIsOneGroup{}, AccountIsOneGroup{}

	agent := testRef("bob", "node")
	owner := "keys:" + agent
	client, ctx := dialDispatcher(t, serveDispatcherAs(t, b, agent))
	// Each stream's header comes once B registered the agent and wrote its
	// record (TestConnectHTTPAcceptsOnceRegistered).
	tunnel, err := client.AgentTunnel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tunnel.Header(); err != nil {
		t.Fatal(err)
	}
	http, err := client.ConnectHTTP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := http.Header(); err != nil {
		t.Fatal(err)
	}
	if got := mustOwner(t, b, agent); got != owner {
		t.Fatalf("replica B: owner of its agent = %q, want %q", got, owner)
	}
	// Both of its records (AgentTunnel's, ConnectHTTP's) name the owner, and
	// so do their renewals (they write the stream's Session).
	for name, inv := range map[string]directory.IPInventory{"tunnel": a.StreamerIPInventory, "http": a.IPInventory} {
		if _, s, err := inv.(directory.SessionStore).GetSession(t.Context(), agent); err != nil || s.Account != owner {
			t.Fatalf("the agent's %s record names no owner (%v)", name, err)
		}
	}
	if s, _ := b.Upstreams.Load(agent); s == nil || s.(*GRPCStream).Session().Account != owner {
		t.Fatal("the tunnel session's renewals would drop its owner")
	}
	if _, local := a.AgentOwners.Load(agent); local {
		t.Fatal("replica A must not know the agent from a connection")
	}
	if got := mustOwner(t, a, agent); got != owner {
		t.Fatalf("replica A: owner from the record = %q, want %q", got, owner)
	}
	bobHub, eveHub := testRef("bob-2", "hub"), testRef("eve", "hub")
	a.RegisterAgent(bobHub, owner, "")          // the same owner, on A
	a.RegisterAgent(eveHub, "keys:"+eveHub, "") // another owner, on A
	if !mustReach(t, a.A2AReaches, bobHub, agent) {
		t.Error("the owner's agent on replica A must reach its agent on replica B")
	}
	if mustReach(t, a.A2AReaches, eveHub, agent) {
		t.Error("another owner's agent must not reach it")
	}

	// A record that names no account.
	old := testRef("old", "node")
	if _, err := mc.Set(t.Context(), directory.GetStreamerCacheKey(old), directory.Value{PodIP: "10.0.0.3", Since: time.Now().UnixNano(), Seq: 1, Credential: "tag"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if got := mustOwner(t, a, old); got != "" {
		t.Fatalf("owner of a record with no account = %q, want none", got)
	}
	if mustReach(t, a.A2AReaches, bobHub, old) {
		t.Error("an agent whose owner is unknown must not be reached")
	}
}

// mustOwner is d.OwnerForAgent for a test whose directory answers.
func mustOwner(t *testing.T, d *Dispatcher, agentID string) string {
	t.Helper()
	owner, err := d.OwnerForAgent(agentID)
	if err != nil {
		t.Fatalf("OwnerForAgent(%q): %v", agentID, err)
	}
	return owner
}

// mustReach is a reach rule's answer for a test whose directory answers.
func mustReach(t *testing.T, reaches func(caller, target string) (bool, error), caller, target string) bool {
	t.Helper()
	ok, err := reaches(caller, target)
	if err != nil {
		t.Fatalf("reach(%q, %q): %v", caller, target, err)
	}
	return ok
}
