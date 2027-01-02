// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
)

// The share wire's version range at the CLI (relay-core spec/WireVersion.tla): each refusal names its one next step, and nothing is
// opened or claimed.

// TestSendBelowRelayMinWire: a relay whose MinWire is above this build's
// range refuses the open; nfltr send says to run nfltr update.
func TestSendBelowRelayMinWire(t *testing.T) {
	t.Parallel()
	f := newFakeRelay(t, anonshare.DefaultLimits)
	f.RV.MinWire = anonshare.MaxWire + 1
	s := newTerm(t, "", false)
	if c := sendCmd([]string{"--relay", f.Host, tree(t)}, s.io); c != 1 ||
		!strings.Contains(s.err.String(), "update the app") || !strings.Contains(s.err.String(), "nothing was shared: run nfltr update, then run nfltr send") {
		t.Fatalf("%d %s", c, s.err)
	}
	if f.RV.Len() != 0 {
		t.Fatal("a refused open opened a share")
	}
}

// TestSendBelowListMinAppWire: a signed relay list whose min_app_wire is
// above this build's range refuses before any open.
func TestSendBelowListMinAppWire(t *testing.T) {
	t.Parallel()
	f := newFakeRelay(t, anonshare.DefaultLimits)
	l := list(10, rl(7, f.Host, 100))
	l.MinAppWire = anonshare.MaxWire + 1
	newListServer(t, l)
	s := newTerm(t, "", false)
	if c := sendCmd([]string{tree(t)}, s.io); c != 1 || !strings.Contains(s.err.String(), "run nfltr update, then run nfltr send") {
		t.Fatalf("%d %s", c, s.err)
	}
	if f.RV.Len() != 0 {
		t.Fatal("a build the list retired opened a share")
	}
}

// openAs opens a share on f as a build of range w and returns its code.
func openAs(t *testing.T, host string, w anonshare.Wire) string {
	t.Helper()
	cl := relayClient(tctx(t), host)
	cl.Wire, cl.At = w, namedAt(tctx(t), host)
	o, err := cl.Open(tctx(t), anonshare.KindShare, 0)
	must(t, err)
	t.Cleanup(func() { o.Mailbox.(*anonshare.HTTPMailbox).Close() })
	number, err := codeNumber(cl.At, o.Channel)
	must(t, err)
	code, _, err := anonshare.NewCode(number)
	must(t, err)
	return code
}

// TestReceiveOlderThanSender: a sender of a newer wire only: nfltr receive
// says to update; the code stays unused and the share open.
func TestReceiveOlderThanSender(t *testing.T) {
	t.Parallel()
	f := newFakeRelay(t, anonshare.DefaultLimits)
	code := openAs(t, f.Host, anonshare.Wire{Lo: anonshare.MaxWire + 1, Hi: anonshare.MaxWire + 1})
	r := newTerm(t, "", false)
	if c := receiveCmd([]string{"--yes", "--relay", f.Host, "--to", t.TempDir(), code}, r.io); c != 1 ||
		!strings.Contains(r.err.String(), "the code is still unused: run nfltr update, then nfltr receive again") {
		t.Fatalf("%d %s", c, r.err)
	}
	if f.RV.Len() != 1 {
		t.Fatal("the refused claim touched the share")
	}
}

// TestReceiveNewerThanSender: a sender of an older wire only: nfltr
// receive says to ask the sender to update, never this side's update.
func TestReceiveNewerThanSender(t *testing.T) {
	t.Parallel()
	f := newFakeRelay(t, anonshare.DefaultLimits)
	code := openAs(t, f.Host, anonshare.Wire{Lo: 1, Hi: anonshare.MinWire - 1})
	r := newTerm(t, "", false)
	if c := receiveCmd([]string{"--yes", "--relay", f.Host, "--to", t.TempDir(), code}, r.io); c != 1 ||
		!strings.Contains(r.err.String(), "ask them to update the app (or nfltr), then share a new code") || strings.Contains(r.err.String(), "run nfltr update") {
		t.Fatalf("%d %s", c, r.err)
	}
}

// TestSendOlderThanReceiver: a receiver of a newer wire only claims:
// it is told to ask the sender to update, and nfltr send says to run
// nfltr update (the relay's END update), never a damaged share.
func TestSendOlderThanReceiver(t *testing.T) {
	t.Parallel()
	f := newFakeRelay(t, anonshare.DefaultLimits)
	s, code, _, sdone := startSend(t, []string{"--relay", f.Host, tree(t)}, false)
	n, _, err := anonshare.ParseCode(code)
	must(t, err)
	cl := relayClient(tctx(t), f.Host)
	cl.Wire, cl.At = anonshare.Wire{Lo: anonshare.MaxWire + 1, Hi: anonshare.MaxWire + 1}, namedAt(tctx(t), f.Host)
	_, ch, ok := relaylist.Split(n, cl.At.Digits)
	if !ok {
		t.Fatalf("code %q splits no channel at %d digits", code, cl.At.Digits)
	}
	if _, _, err := cl.ClaimChannel(tctx(t), ch); err == nil || !strings.Contains(err.Error(), "ask them to update") {
		t.Fatalf("the newer receiver's claim: %v, want ErrPeerUpdate", err)
	}
	if c := wait(t, sdone); c != 1 || !strings.Contains(s.err.String(), "run nfltr update, then run nfltr send") {
		t.Fatalf("send %d: %s\n%s", c, s.err, s.out)
	}
}
