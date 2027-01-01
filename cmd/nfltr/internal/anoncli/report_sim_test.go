// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// TestShareEndReports: at a share's end each side tells the relay once how
// its transfer travelled, and the relay counts both by role. In the lab no
// direct path forms, so a small share finishes on the relay before the
// direct path was decided (finished-early, shown on both path lines); with
// the receiver on relay only, it says relay-only and the sender
// peer-relay-only; a sender on relay only reports relay-only, and no
// path line of its own says peer-relay-only, whatever the receiver tells
// it. No report holds a code, a name or a size.
func TestShareEndReports(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name            string
		relayOnly       bool // the receiver's
		sendRelayOnly   bool
		send, recv      string
		sendLine, recvL string
	}{
		{"tiny file finishes early", false, false, ReasonFinishedEarly, ReasonFinishedEarly, ReasonFinishedEarly, ReasonFinishedEarly},
		{"receiver relay only", true, false, ReasonPeerRelayOnly, ReasonRelayOnly, ReasonPeerRelayOnly, ""},
		{"sender relay only", false, true, ReasonRelayOnly, ReasonFinishedEarly, "", ReasonFinishedEarly},
		{"both relay only", true, true, ReasonRelayOnly, ReasonRelayOnly, ReasonRelayOnly, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newNF1Lab(t)
				var mu sync.Mutex
				got := map[string]anonshare.Counted{}
				n := 0
				l.relay.RV.OnReport = func(r anonshare.Counted) { // the rendezvous' lock held
					mu.Lock()
					defer mu.Unlock()
					got[r.Role] = r
					n++
				}
				var lines [2][]string
				if c.sendRelayOnly {
					l.ctx = WithRelayOnly(l.ctx, true)
				}
				s := l.send(t, tree(t))
				s.o.OnPath = func(_ bool, why string) { mu.Lock(); lines[0] = append(lines[0], why); mu.Unlock() }
				tg, err := ParseTarget("", s.o.Code)
				if err != nil {
					t.Fatal(err)
				}
				tg.RelayOnly = c.relayOnly
				in, err := Claim(l.ctx, tg)
				if err != nil {
					t.Fatal(err)
				}
				in.OnPath = func(_ bool, why string) { mu.Lock(); lines[1] = append(lines[1], why); mu.Unlock() }
				if _, err := in.Accept(l.ctx, t.TempDir(), nil); err != nil {
					t.Fatalf("accept: %v", err)
				}
				accepted := time.Now()
				if err := <-s.done; err != nil {
					t.Fatalf("run: %v", err)
				}
				// The sender ends with the receiver: one that waits out a
				// session the receiver left without a reset ends after the
				// relay told it the receiver is gone, its report unsent.
				if late := time.Since(accepted); late >= closeGaveUp {
					t.Errorf("the sender ended %v after the receiver: a session of its was left without the receiver's reset", late)
				}
				synctest.Wait()
				mu.Lock()
				defer mu.Unlock()
				if n != 2 {
					t.Fatalf("the relay counted %d reports, want one a side: %+v", n, got)
				}
				for role, why := range map[string]string{"send": c.send, "recv": c.recv} {
					r := got[role]
					if r.Platform != "cli" || r.Path != "relay" || r.Reason != why || r.Switches != 0 {
						t.Errorf("%s reported %+v, want cli, relay, %s", role, r, why)
					}
				}
				for i, want := range []string{c.sendLine, c.recvL} {
					if want != "" && !slices.Contains(lines[i], want) {
						t.Errorf("side %d's path line got %v, want %s", i, lines[i], want)
					}
				}
				if c.sendRelayOnly && slices.Contains(lines[0], ReasonPeerRelayOnly) {
					t.Errorf("a relay-only sender's path lines %v blame the other side (%s); relay only is its own choice", lines[0], ReasonPeerRelayOnly)
				}
				for _, w := range []string{s.o.Code, "photos"} {
					for _, r := range got {
						if strings.Contains(r.Platform+r.Path+r.Reason, w) {
							t.Errorf("a report names %q: %+v", w, r)
						}
					}
				}
			})
		})
	}
}
