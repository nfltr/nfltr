// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"strings"
	"testing"
)

// Exit 10's message: the service, why, and the two ways in. A serving
// nfltr older than the code this machine joined with knows no rule for it
// until it is updated.
func TestRefusedByRulesMessage(t *testing.T) {
	t.Parallel()
	want := "work-laptop/hello: no rule lets this machine use it (or this machine is revoked or expired, or the nfltr on work-laptop is older than the code this machine joined with: run nfltr update there). The owner can allow it (nfltr access allow <who> work-laptop/hello); or ask for a time: nfltr access request work-laptop/hello --for 4h (a request already approved: run nfltr access grants here first, it fetches the grant)"
	if got := refusedByRules("work-laptop/hello"); got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if got := refusedByRules("hello"); !strings.Contains(got, "or the nfltr on its machine is older ") {
		t.Fatalf("a bare service name: %q", got)
	}
}

// F3: a serve --recv of another version asks for nfltr update; a target
// that is no recv service says so; ours passes.
func TestRecvHelloVersion(t *testing.T) {
	t.Parallel()
	if err := recvHello([]byte("\x00nfltr-recv/2\n")); err != nil {
		t.Fatalf("our hello: %v", err)
	}
	for _, h := range []string{"\x00nfltr-recv/3\n", "\x00nfltr-recv/1\n", "\x00nfltr-recv/10"} {
		if err := recvHello([]byte(h)); err != errRecvVersion || !strings.Contains(err.Error(), "nfltr update") {
			t.Errorf("hello %q: %v, want the update refusal", h, err)
		}
	}
	for _, h := range []string{"\x00nfltr-exec/1\n", "SSH-2.0-OpenSSH\n"} {
		if err := recvHello([]byte(h)); err != errNotRecv {
			t.Errorf("hello %q: %v, want not a recv service", h, err)
		}
	}
}
