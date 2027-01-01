// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/directory"
	"github.com/nfltr/nfltr/relaycore/core/identity"
)

// readCounter counts the records and the set members a directory reads.
type readCounter struct {
	directory.Cache
	read atomic.Int64
}

func (c *readCounter) Get(ctx context.Context, key string) (*directory.Value, error) {
	c.read.Add(1)
	return c.Cache.Get(ctx, key)
}

func (c *readCounter) SInter(ctx context.Context, keys ...string) ([]string, error) {
	out, err := c.Cache.SInter(ctx, keys...)
	c.read.Add(int64(len(out)))
	return out, err
}

// machineN is a valid machine id, one per i (the last letter holds the
// encoding's padding bits, so it stays an a).
func machineN(i int) identity.MachineID {
	s := []byte(strings.Repeat("a", 26))
	for j := len(s) - 2; i > 0; i, j = i/26, j-1 {
		s[j] = byte('a' + i%26)
	}
	id, err := identity.ParseMachineID("m-" + string(s))
	if err != nil {
		panic(err)
	}
	return id
}

// fleetDispatcher has n machines of one agent each, connected here and in
// the shared inventory, and machine 0 a second agent on another replica.
func fleetDispatcher(tb testing.TB, n int) (*Dispatcher, *readCounter) {
	tb.Helper()
	c := &readCounter{Cache: directory.NewMemoryCache()}
	pod := func(ip string) directory.IPInventory {
		inv, err := directory.NewIPInventory(slog.New(slog.DiscardHandler), c, time.Minute, "127.0.0.1", directory.GetDispatcherCacheKey, directory.WithPodIP(ip))
		if err != nil {
			tb.Fatal(err)
		}
		return inv
	}
	here, there := pod("10.0.0.1"), pod("10.0.0.2")
	d := &Dispatcher{Agents: &AgentTable{}, IPInventory: here, Logger: slog.New(slog.DiscardHandler)}
	claim := func(inv directory.IPInventory, id string) {
		if _, err := inv.(directory.SessionStore).ClaimSession(tb.Context(), id, directory.Session{Since: time.Now(), Services: "pg=tcp"}, map[string]string{"env": "prod"}, nil, time.Hour); err != nil {
			tb.Fatal(err)
		}
	}
	for i := range n {
		id := string(machineN(i)) + "-up"
		claim(here, id)
		d.Agents.Store(id, &HTTPStream{ID: id})
	}
	claim(there, string(machineN(0))+"-other")
	c.read.Store(0)
	return d, c
}

// TestMachineAgentsReadsOneMachine: the agents of a machine, here and on
// another replica, are found by reading that machine's records alone,
// however many agents the relay has; one that left is not found again.
func TestMachineAgentsReadsOneMachine(t *testing.T) {
	t.Parallel()
	d, c := fleetDispatcher(t, 1000)
	want := []string{string(machineN(0)) + "-other", string(machineN(0)) + "-up"}
	got, err := d.machineAgents(t.Context(), machineN(0))
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("agents %v, %v; want %v", got, err, want)
	}
	if n := c.read.Load(); n > 4 { // two members, two records
		t.Errorf("one machine's agents took %d reads of the directory with 1000 agents connected, want 4", n)
	}
	if got, err := d.machineAgents(t.Context(), machineN(5000)); err != nil || len(got) != 0 {
		t.Errorf("a machine not connected has agents %v, %v", got, err)
	}
	up := want[1]
	s, _ := d.Agents.Load(up)
	d.Agents.CompareAndDelete(up, &HTTPStream{ID: up}) // a replaced session's end
	if got := d.Agents.ofMachine(machineN(0)); !slices.Equal(got, []string{up}) {
		t.Errorf("after a replaced session's end the table has %v, want %s", got, up)
	}
	d.Agents.CompareAndDelete(up, s)
	if err := d.IPInventory.DeleteIPs(t.Context(), up); err != nil {
		t.Fatal(err)
	}
	if got, err := d.machineAgents(t.Context(), machineN(0)); err != nil || !slices.Equal(got, want[:1]) {
		t.Errorf("after %s left: %v, %v; want %v", up, got, err, want[:1])
	}
}

// TestAgentTableIndexFollowsTheTable: whatever order an agent's sessions
// come and go in at once, the machine's agents are those the table holds.
func TestAgentTableIndexFollowsTheTable(t *testing.T) {
	t.Parallel()
	var table AgentTable
	m := machineN(7)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			id := string(m) + "-s" + strconv.Itoa(i%3)
			for range 500 {
				s := &HTTPStream{ID: id}
				table.Store(id, s)
				table.CompareAndDelete(id, s)
			}
			if i == 0 {
				table.Store(string(m)+"-kept", &HTTPStream{})
			}
		})
	}
	wg.Wait()
	var held []string
	table.Range(func(id string, _ *HTTPStream) bool { held = append(held, id); return true })
	got := table.ofMachine(m)
	slices.Sort(held)
	slices.Sort(got)
	if len(held) == 0 || !slices.Equal(got, held) {
		t.Errorf("the machine has %v, the table holds %v", got, held)
	}
}

// BenchmarkMachineAgents: what an open by machine name looks up; its time
// does not grow with the agents connected.
func BenchmarkMachineAgents(b *testing.B) {
	for _, n := range []int{1_000, 10_000} {
		b.Run(fmt.Sprintf("agents=%d", n), func(b *testing.B) {
			d, _ := fleetDispatcher(b, n)
			b.ReportAllocs()
			for b.Loop() {
				if got, err := d.machineAgents(b.Context(), machineN(0)); err != nil || len(got) != 2 {
					b.Fatal(got, err)
				}
			}
		})
	}
}
