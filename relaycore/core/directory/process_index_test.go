// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package directory

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// TestProcessIndex: every replica learns which process of an agent, for a
// credential, was last taken as new: the later claim of two, whichever is
// written last. One that comes again changes nothing and starts no record.
// The store holds no instance.
func TestProcessIndex(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemoryCache()
	at := func(host string) *ipInventory {
		inv, err := NewIPInventory(slog.New(slog.DiscardHandler), store, time.Second, "", GetDispatcherCacheKey, WithPodIP(host))
		if err != nil {
			t.Fatal(err)
		}
		return inv.(*ipInventory)
	}
	one, two := at("10.0.0.1"), at("10.0.0.2")
	a, b := dataplane.NewInstance(), dataplane.NewInstance()
	put := func(on *ipInventory, i dataplane.Instance, cred string, seq int64, again bool) {
		t.Helper()
		if err := on.PutProcess(ctx, "agent", i, Session{Seq: seq, Credential: cred}, again); err != nil {
			t.Fatal(err)
		}
	}
	replaced := func(what string, i dataplane.Instance, cred string, want bool) {
		t.Helper()
		for _, from := range []*ipInventory{one, two} {
			if got, err := from.Replaced(ctx, "agent", cred, i); got != want || err != nil {
				t.Fatalf("%s: replaced %v, %v from %s; want %v", what, got, err, from.pod(), want)
			}
		}
	}
	replaced("no record", a, "c", false)
	put(one, a, "c", 1, true)
	replaced("one that came again to an empty store starts no record", b, "c", false)
	put(one, a, "c", 2, false)
	replaced("the newest", a, "c", false)
	put(two, b, "c", 4, false)
	replaced("another one was taken", a, "c", true)
	replaced("the newest", b, "c", false)
	put(one, a, "c", 3, false)
	replaced("an earlier claim, written late", b, "c", false)
	put(one, a, "c", 5, true)
	replaced("the replaced one came again", b, "c", false)
	put(one, a, "other", 6, false)
	replaced("another credential's", b, "c", false)
	v, err := store.Get(ctx, one.processKey("agent", "c"))
	if err != nil || strings.Contains(v.Labels[processOf], b.Header()) {
		t.Errorf("the record %+v, %v: want one with no instance in it", v, err)
	}
}
