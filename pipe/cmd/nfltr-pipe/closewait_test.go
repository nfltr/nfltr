// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

// TestCleanEndClosesAtOnce: after a clean end (each side read the other's
// last byte and its end) a Close waits for no bound on any path: direct,
// through one relay, and chained (the dialler on one replica of the
// relay, the listener's agent on another). The network here has no
// delay, so each Close takes none of the bubble's clock; a Close that
// waits out a bound (tlsend.EndBound, the data connection's drain, the
// listener's: 5 s each) shows as that bound. Before link timed a GOAWAY
// sent at its connection's first instant, the dialler's Close took 5 s
// on the relayed and chained rows (the drain never saw its pong).
func TestCleanEndClosesAtOnce(t *testing.T) {
	t.Parallel()
	for _, p := range []struct {
		path
		chain bool
	}{{paths[0], false}, {paths[1], false}, {path{"chained", false, nfnet.DirectOff}, true}} {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				lt := testRelay(t) // the listener's relay; dt: the dialler's
				dt := lt
				if p.chain {
					n := memnettest.NewNet(1)
					rs := relaycoretest.NewSimReplicas(t, n, nil, relayHost, "10.9.0.2")
					lt, dt = &testNet{n: n, r: rs[1], host: relayHost}, &testNet{n: n, r: rs[0], host: relayHost}
				}
				l, _, err := nf1.Mint(lt.host)
				if err == nil && p.direct != nfnet.DirectOff {
					l, err = l.WithDirect()
				}
				if err != nil {
					t.Fatal(err)
				}
				cfg := listenCfg(lt, p.anon)
				cfg.Agent = "pipe-closewait"
				ln, err := nfnet.Listen(lt.on(t.Context()), cfg, "pipe", nfnet.ListenOptions{Address: l, Direct: p.direct})
				if err != nil {
					t.Fatal(err)
				}
				served := make(chan time.Duration, 1)
				go func() {
					s, err := ln.Accept()
					if err != nil {
						t.Errorf("accept: %v", err)
						served <- 0
						return
					}
					if b, err := io.ReadAll(s); err != nil || string(b) != "ping" {
						t.Errorf("the listener read %q, %v; want ping, then the end", b, err)
					}
					if _, err := s.Write([]byte("pong")); err != nil {
						t.Errorf("the listener's write: %v", err)
					}
					start := time.Now()
					if err := s.Close(); err != nil {
						t.Errorf("the listener's close: %v", err)
					}
					served <- time.Since(start)
				}()
				tg, err := nfnet.ParseTarget(ln.Address())
				if err != nil {
					t.Fatal(err)
				}
				d, err := nfnet.NewDialer(dialCfg(dt))
				if err != nil {
					t.Fatal(err)
				}
				defer d.Close() //nolint:errcheck
				c, err := d.DialTarget(dt.on(t.Context()), tg, nfnet.DialOptions{Direct: p.direct})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := c.Write([]byte("ping")); err != nil {
					t.Fatal(err)
				}
				if err := c.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				if b, err := io.ReadAll(c); err != nil || string(b) != "pong" {
					t.Fatalf("the dialler read %q, %v; want pong, then the end", b, err)
				}
				start := time.Now()
				if err := c.Close(); err != nil {
					t.Errorf("the dialler's close: %v", err)
				}
				dialled := time.Since(start)
				listened := <-served
				start = time.Now()
				if err := ln.Close(); err != nil {
					t.Errorf("the listener's own close: %v", err)
				}
				t.Logf("close after a clean end: dialler %v, listener's session %v, listener %v", dialled, listened, time.Since(start))
				if dialled != 0 || listened != 0 {
					t.Errorf("a close after a clean end waited (dialler %v, listener's session %v), want 0 on a network without delay", dialled, listened)
				}
			})
		})
	}
}
