// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package httpingress

import (
	"bytes"
	"context"
	"runtime/pprof"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relaycore/core/session"
	"github.com/spf13/viper"
)

// reapers counts the running transaction-registry reapers labelled
// lifetime=name (a goroutine inherits its starter's labels).
func reapers(name string) int {
	var buf bytes.Buffer
	_ = pprof.Lookup("goroutine").WriteTo(&buf, 1)
	n := 0
	for _, rec := range strings.Split(buf.String(), "\n\n") {
		if strings.Contains(rec, `"lifetime":"`+name+`"`) && strings.Contains(rec, "txnregistry.(*TransactionRegistry[...]).reap+") {
			c, _ := strconv.Atoi(strings.Fields(rec)[0])
			n += c
		}
	}
	return n
}

// TestIngressReaperEndsWithTheRelay: the proxy's transaction reaper, started
// by a request, ends when the relay's run (Attach's ctx) ends; it ran on
// until an idle tick (30 s) and failed relaytest's leak check.
func TestIngressReaperEndsWithTheRelay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, ingressReaperEndsWithTheRelay)
}

func ingressReaperEndsWithTheRelay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ing := newIngress(ctx, &testHost{core: &session.Core{}}, viper.New())
	cleanup := func() {}
	pprof.Do(context.Background(), pprof.Labels("lifetime", t.Name()), func(context.Context) {
		_, cleanup = ing.proxy.txnRegistry.Register("txn-lifetime", context.Background(), testLogger())
	})
	defer cleanup()
	synctest.Wait()
	if n := reapers(t.Name()); n != 1 {
		t.Fatalf("a Register started %d reapers, want 1", n)
	}
	cancel()
	synctest.Wait()
	if n := reapers(t.Name()); n != 0 {
		t.Fatalf("%d reapers still run after the relay's run ended", n)
	}
}
