// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"strings"
	"sync"
	"testing"
	"testing/synctest"
)

// TestRelayClientPathLines: the share client's path events reach the
// debug log (VERBOSE=1) in the words relayClient's doc promises: a move
// to QUIC.
func TestRelayClientPathLines(t *testing.T) {
	//serial: sets the package's debug log (SetDebugLog)
	var lines []string
	SetDebugLog(func(l string) { lines = append(lines, l) })
	t.Cleanup(func() { SetDebugLog(nil) })
	c := relayClient(tctx(t), "relay.example")
	if !c.Select || c.Moved == nil {
		t.Fatalf("relay client Select %v, Moved %v: want the path's events", c.Select, c.Moved != nil)
	}
	c.Moved("lossy")
	want := []string{"path: relay carrier moved to QUIC (lossy)"}
	if len(lines) != 1 || lines[0] != want[0] {
		t.Fatalf("debug lines %q, want %q", lines, want)
	}
}

// TestNF1ConfigKeepsTheRelayPort: a share relay named with its port (a
// local or self-hosted relay, 127.0.0.1:8443) carries its nf1 leg on that
// port; only a bare host gets the HTTPS port 443, never twice.
func TestNF1ConfigKeepsTheRelayPort(t *testing.T) {
	t.Parallel()
	e := newEnv()
	for in, want := range map[string][2]string{
		"relay.example":     {"relay.example", "relay.example:443"},
		"relay.example:443": {"relay.example", "relay.example:443"},
		"127.0.0.1:8443":    {"127.0.0.1:8443", "127.0.0.1:8443"},
		"[::1]:8443":        {"[::1]:8443", "[::1]:8443"},
		"[2001:db8::1]":     {"[2001:db8::1]", "[2001:db8::1]:443"},
	} {
		c := e.nf1Config(in)
		if c.Relay != want[0] || c.AgentRelay != want[1] {
			t.Errorf("nf1Config(%q) = %q, %q; want %q, %q", in, c.Relay, c.AgentRelay, want[0], want[1])
		}
	}
}

// TestNF1ConfigTrustsThePinnedRelay: PinRelay's pin (a lab or self-hosted
// relay's self-signed certificate) verifies the share relay's nf1 leg too,
// not only its share calls; with no pin the system roots do (RelayTLS nil).
func TestNF1ConfigTrustsThePinnedRelay(t *testing.T) {
	t.Parallel()
	e := newEnv()
	if c := e.nf1Config("relay.example"); c.RelayTLS != nil {
		t.Fatalf("no pin, RelayTLS %+v: want the system roots", c.RelayTLS)
	}
	if err := e.pinRelay("sha256:" + strings.Repeat("ab", 32)); err != nil {
		t.Fatal(err)
	}
	if c := e.nf1Config("127.0.0.1:8443"); c.RelayTLS == nil || c.RelayTLS.VerifyConnection == nil {
		t.Fatalf("pinned, RelayTLS %+v: want the pin's verifier", c.RelayTLS)
	}
}

// TestReceiveStagesReachTheDebugLog: a receive says where its time went
// (xfer.Stages) on the debug log (VERBOSE=1, the apps' SetDebugLog), once.
func TestReceiveStagesReachTheDebugLog(t *testing.T) {
	//serial: sets the package's debug log (SetDebugLog)
	var mu sync.Mutex
	var stages []string
	SetDebugLog(func(l string) {
		if strings.HasPrefix(l, "receive stages: ") {
			mu.Lock()
			stages = append(stages, l)
			mu.Unlock()
		}
	})
	t.Cleanup(func() { SetDebugLog(nil) })
	synctest.Test(t, func(t *testing.T) {
		l := newNF1Lab(t)
		s := l.send(t, tree(t))
		in := l.claim(t, s.o.Code)
		if _, err := in.Accept(l.ctx, t.TempDir(), nil); err != nil {
			t.Fatalf("accept: %v", err)
		}
		if err := <-s.done; err != nil {
			t.Fatalf("run: %v", err)
		}
	})
	mu.Lock()
	defer mu.Unlock()
	if len(stages) != 1 || !strings.Contains(stages[0], "read ") || !strings.Contains(stages[0], "stalled for the disk ") || !strings.Contains(stages[0], "sync ") {
		t.Fatalf("debug lines %q, want one line naming the receive's stages", stages)
	}
}
