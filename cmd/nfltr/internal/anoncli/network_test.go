// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/send/xfer"
)

// TestNetworkLinesNameTheNextStep: nfltr send and nfltr receive print the
// stall, this machine's or the other device's, with what to check and
// that the transfer resumes by itself, the resume, and a dead network's end with its next step: the command that
// shares again, or the sender's new code, with what the receive kept.
func TestNetworkLinesNameTheNextStep(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	say := netLine(&out)
	say(ReasonNetworkStalled)
	if got := out.String(); !strings.Contains(got, "No connection: nothing was acknowledged for 15 s") || !strings.Contains(got, "Check this machine's network") || !strings.Contains(got, "resumes by itself") {
		t.Errorf("the stall's line %q, want what happened, what to check, and that it resumes by itself", got)
	}
	out.Reset()
	say(ReasonNetworkResumed)
	if got := out.String(); !strings.Contains(got, "The transfer is moving again.") {
		t.Errorf("the resume's line %q", got)
	}
	out.Reset()
	say(ReasonPeerStalled)
	if got := out.String(); !strings.Contains(got, "The other device stopped responding: it answered nothing for 15 s") || !strings.Contains(got, "this machine still reaches the relay") || !strings.Contains(got, "Ask them to check their network") || !strings.Contains(got, "resumes by itself") || strings.Contains(got, "No connection") {
		t.Errorf("the other device's stall's line %q, want whose stall it is, who checks what, and that it resumes by itself", got)
	}
	out.Reset()
	say("a-later-reason")
	if out.Len() != 0 {
		t.Errorf("a reason this nfltr does not know printed %q, want nothing", out.String())
	}
	dead := ErrNetworkDead{ErrConnLost{&xfer.OutageError{For: receiveOutage, Err: context.DeadlineExceeded}}}
	if got := sendDead("nfltr send a.bin").Error(); !strings.Contains(got, "no connection") || !strings.Contains(got, "check this machine's network, then run nfltr send a.bin") {
		t.Errorf("a send's dead network %q, want the check and the command that shares again", got)
	}
	if got := recvErr(context.Background(), dead, true).Error(); !strings.Contains(got, "no connection") || !strings.Contains(got, "nothing was kept: check this machine's network, then ask the sender for a new code") {
		t.Errorf("a receive's dead network %q, want the check and the next step", got)
	}
	got := recvErr(context.Background(), ErrKept{Err: dead, Bytes: 1 << 20}, true).Error()
	if !strings.Contains(got, "the 1.0 MB received are kept") || strings.Contains(got, "nothing was kept") || !strings.Contains(got, "check this machine's network") {
		t.Errorf("a receive's dead network with bytes kept %q, want what is kept and the check", got)
	}
}
