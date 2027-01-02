// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/platform/connlimit"
)

// sourceLimits are the relay's default limits of one source address
// (platform/config; TestNF1SourceDefaults there).
func sourceLimits() nf1Limits {
	return nf1Limits{
		conns:      connlimit.NewAccounts(connlimit.Limits{SourceMax: 16, SourceRate: 2, SourceBurst: 10}),
		extraConns: connlimit.NewAccounts(connlimit.Limits{SourceMax: 32, SourceRate: 4, SourceBurst: 16}),
	}
}

// TestExtraConnectionsLeaveTheFirstOnesRoom: a source that opens extra
// connections as fast as it can holds and opens no more than their own
// limit, and every first connection its own limit allows is still
// admitted; the two together bound what one source holds.
func TestExtraConnectionsLeaveTheFirstOnesRoom(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &Frontend{}
		f.nf1Once.Do(func() { f.nf1 = sourceLimits() })
		admit := func(extra bool, tries int) (admitted int) {
			r := httptest.NewRequest(http.MethodGet, dataplane.UpgradePath, nil)
			r.RemoteAddr = "192.0.2.1:4000"
			if extra {
				r.Header.Set(dataplane.ExtraHeader, "1")
			}
			for range tries {
				if _, ok := f.admitAnonymous(r); ok {
					admitted++
				}
			}
			return admitted
		}
		if x, first := admit(true, 1000), admit(false, 1000); x != 16 || first != 10 {
			t.Errorf("at once %d extra and %d first connections, want 16 and 10", x, first)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute) // both buckets full again
		defer cancel()
		<-ctx.Done()
		if x, first := admit(true, 1000), admit(false, 1000); x != 16 || first != 6 {
			t.Errorf("a minute later %d extra and %d first connections more, want 16 and 6: 32 and 16 open", x, first)
		}
	})
}

// TestExtraHeaderReachesTheRelay: the client's extra upgrade is counted as
// one, and refused with 429 once they are used up, while an ordinary
// upgrade is admitted.
func TestExtraHeaderReachesTheRelay(t *testing.T) {
	t.Parallel()
	f := &Frontend{Logger: slog.New(slog.DiscardHandler)}
	f.nf1Once.Do(func() {
		f.nf1 = nf1Limits{
			conns:      connlimit.NewAccounts(connlimit.Limits{SourceMax: 1}),
			extraConns: connlimit.NewAccounts(connlimit.Limits{SourceMax: 1}),
		}
	})
	f.Caller = func(*http.Request) (identity.Principal, error) { return identity.Principal{}, nil }
	f.Config = func() Config { return Config{Enabled: true, NF1: true} }
	srv := httptest.NewServer(f)
	defer srv.Close()
	release, ok := f.admitAnonymous(&http.Request{RemoteAddr: "127.0.0.1:1", Header: http.Header{dataplane.ExtraHeader: {"1"}}})
	if !ok {
		t.Fatal("the first extra connection is refused")
	}
	defer release()
	status := func(up func(net.Conn) error) int {
		t.Helper()
		nc, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer nc.Close() //nolint:errcheck
		_ = stalltest.SetDeadline(nc, 10*time.Second)
		nu, ok := up(nc).(*dataplane.NoUpgradeError) //nolint:errorlint // returned bare
		if !ok {
			return 0
		}
		return nu.Status
	}
	if got := status(func(nc net.Conn) error {
		_, _, err := dataplane.UpgradeExtra(t.Context(), nc, "relay", 1<<20)
		return err
	}); got != http.StatusTooManyRequests {
		t.Errorf("an extra connection over the limit: %d, want 429", got)
	}
	// Admitted, it ends at the next check: this relay has no TCP dispatcher.
	if got := status(func(nc net.Conn) error {
		_, _, err := dataplane.Upgrade(t.Context(), nc, "relay", "", 1<<20)
		return err
	}); got == http.StatusTooManyRequests {
		t.Error("an ordinary connection is refused for the extra ones")
	}
}
