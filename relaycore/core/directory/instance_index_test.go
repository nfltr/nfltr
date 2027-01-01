// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package directory

import (
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// TestInstanceIndex: every replica learns which one has an agent process;
// only that replica removes the record, another agent never takes it, and
// the store holds no instance.
func TestInstanceIndex(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemoryCache()
	at := func(host string) *ipInventory {
		inv, err := NewIPInventory(slog.New(slog.DiscardHandler), store, time.Second, "", GetStreamerCacheKey, WithPodIP(host))
		if err != nil {
			t.Fatal(err)
		}
		return inv.(*ipInventory)
	}
	one, two := at("10.0.0.1"), at("10.0.0.2")
	i := dataplane.NewInstance()
	where := func(from *ipInventory, host, agent string) {
		t.Helper()
		h, a, err := from.InstanceHolder(ctx, i)
		if h != host || a != agent || (agent == "") != errors.Is(err, ErrAgentNotConnected) {
			t.Fatalf("from %s: at %q, agent %q, %v; want %q, %q", from.pod(), h, a, err, host, agent)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	where(one, "", "")
	must(one.PutInstance(ctx, i, "a", time.Minute))
	where(one, "", "a")
	where(two, "10.0.0.1", "a")
	must(two.PutInstance(ctx, i, "b", time.Minute)) // another agent's claim of it
	where(two, "10.0.0.1", "a")
	must(two.PutInstance(ctx, i, "a", time.Minute)) // it connected elsewhere
	must(one.DeleteInstance(ctx, i))                // its old connection ends late
	where(one, "10.0.0.2", "a")
	must(two.DeleteInstance(ctx, i))
	where(one, "", "")
	if strings.Contains(one.instanceKey(i), hex.EncodeToString(i[:])) || strings.Contains(one.instanceKey(i), i.Header()) {
		t.Error("the store's key holds the instance")
	}
}
