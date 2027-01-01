// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/send/share"
)

// TestNetworkLinesNameTheNextStep: 15 s with no progress on any session
// prints the stall once, with what to check and that the transfer resumes
// by itself; the next progress prints that the connection is back; a
// receive that gave up while stalled names the network and keeps the
// reason. A send into an inbox names its storage too. A sender's lines run only while it serves a session.
func TestNetworkLinesNameTheNextStep(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var out lockedBuf
		p := netLines(&out, "the sender")
		p.Start()
		defer p.Stop()
		time.Sleep(share.StallAfter - time.Millisecond)
		synctest.Wait()
		if got := out.String(); got != "" {
			t.Fatalf("before %v without progress: %q, want nothing", share.StallAfter, got)
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		want := "no connection: nothing was acknowledged for 15 s; check this machine's network, then the sender's: the transfer resumes by itself once packets pass again (Ctrl-C stops it)\n"
		if got := out.String(); got != want {
			t.Fatalf("the stall's lines %q, want once %q", got, want)
		}
		p.Note()
		if got := out.String(); got != want+"the connection is back; the transfer goes on\n" {
			t.Fatalf("after progress %q, want the stall then the resume", got)
		}
		cause := errors.New("relay nf1.sim: unexpected EOF")
		if err := deadNetwork(cause); !errors.Is(err, cause) || !strings.Contains(err.Error(), "no connection") || !strings.Contains(err.Error(), "check this machine's network") {
			t.Fatalf("a receive that gave up while stalled: %v, want the network named, what to check and the reason kept", err)
		}

		// The inbox's machine may wait for its storage: neither line blames a
		// network that may be well.
		var iout lockedBuf
		into := netLines(&iout, theInbox)
		into.Start()
		defer into.Stop()
		time.Sleep(share.StallAfter)
		synctest.Wait()
		into.Note()
		if got := iout.String(); strings.Contains(got, "no connection:") || strings.Contains(got, "is back") ||
			!strings.Contains(got, "or the inbox's machine is waiting for its own storage") || !strings.Contains(got, "\nthe inbox answers again") {
			t.Fatalf("a send into an inbox that acknowledged nothing for %v printed %q", share.StallAfter, got)
		}

		var sout lockedBuf
		live := &serving{p: netLines(&sout, "the receiver")}
		time.Sleep(time.Hour) // serving nothing: silence is no stall
		live.enter()
		live.enter()
		live.leave()
		time.Sleep(share.StallAfter)
		synctest.Wait()
		if got := sout.String(); strings.Count(got, "no connection") != 1 || !strings.Contains(got, "then the receiver's") {
			t.Fatalf("a sender with a silent session for %v printed %q, want the stall once", share.StallAfter, got)
		}
		live.leave()
		time.Sleep(time.Hour)
		synctest.Wait()
		if got := sout.String(); strings.Count(got, "\n") != 1 {
			t.Fatalf("a sender serving nothing printed more: %q", got)
		}
	})
}
