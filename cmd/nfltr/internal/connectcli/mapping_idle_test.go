// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/nfnet"
)

// TestIdleMappingHoldsNoRelayConnection: a stream mapping's Dialer (its
// relay data connections, direct paths and heartbeats) is closed idleClose
// after its last session; a session meanwhile keeps it, and the next
// session after the close dials a new one.
func TestIdleMappingHoldsNoRelayConnection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const idle = 50 * time.Millisecond
		m := &Mapping{Name: "m", Config: nfnet.Config{Relay: "127.0.0.1:1", Plaintext: true}, idleFor: idle,
			Events: &Events{W: io.Discard, Format: FormatNone}}
		d1, rel1, err := m.acquire()
		if err != nil {
			t.Fatal(err)
		}
		rel1()
		rel1() // a second release is a no-op
		time.Sleep(idle / 2)
		d2, rel2, _ := m.acquire() // within idle: the same Dialer, kept
		if d2 != d1 {
			t.Fatal("a session within idleClose got a new Dialer")
		}
		time.Sleep(2 * idle)
		if held(m) == nil {
			t.Fatal("a session still open: its Dialer was closed")
		}
		rel2()
		deadline := time.Now().Add(5 * time.Second)
		for held(m) != nil && time.Now().Before(deadline) {
			time.Sleep(idle / 5)
		}
		if held(m) != nil {
			t.Fatalf("the Dialer is held %v after the last session", time.Since(deadline.Add(-5*time.Second)))
		}
		if _, err := d1.Dial(context.Background(), "x/y", nfnet.DialOptions{}); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("the idle Dialer is not closed: %v", err)
		}
		d3, rel3, err := m.acquire()
		if err != nil || d3 == nil || d3 == d1 {
			t.Fatalf("the next session after the close: %v %v (want a new Dialer)", d3, err)
		}
		rel3()
	})
}

func held(m *Mapping) *nfnet.Dialer {
	m.dmu.Lock()
	defer m.dmu.Unlock()
	return m.dialer
}

// An open whose name does not resolve fails as an error, gives its hold
// on the Dialer back, and does not panic (a nil release ran on that path:
// the relay restart window's forward crashed).
func TestOpenThatCannotResolveReleasesTheDialer(t *testing.T) {
	t.Parallel()
	dest, err := transportcli.ParseDest("desk/ssh")
	if err != nil {
		t.Fatal(err)
	}
	get := func(context.Context, string) ([]byte, int, error) { return nil, 0, errors.New("relay down") }
	m := &Mapping{Name: "m", Target: dest, Names: &transportcli.Names{Get: get}, OpenTimeout: time.Second,
		Config: nfnet.Config{Relay: "127.0.0.1:1", Plaintext: true}, idleFor: time.Hour,
		Events: &Events{W: io.Discard, Format: FormatNone}}
	if _, _, err := m.open(t.Context()); err == nil {
		t.Fatal("open resolved a name the relay could not")
	}
	m.dmu.Lock()
	users := m.users
	m.dmu.Unlock()
	if users != 0 {
		t.Fatalf("%d holds on the Dialer after a failed open, want 0", users)
	}
}
