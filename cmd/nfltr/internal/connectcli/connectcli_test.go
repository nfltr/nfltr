// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
)

// TestMain keeps these tests off every real relay and agent CLI. allow:wrapper
func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }

// TestExitCodes pins dial's exit status per code.
func TestExitCodes(t *testing.T) {
	t.Parallel()
	want := map[string]int{"usage": 1, "auth": 2, "not_found": 3, "refused": 4, "unreachable": 5, "reset": 6, "e2ee_pin_mismatch": 7, "parent_gone": 8, "balance_exhausted": 9, "e2ee_client_refused": 10, "remote_failed": 11, "direct_required": 12}
	if len(ExitCodes) != len(want) {
		t.Fatalf("ExitCodes %v", ExitCodes)
	}
	for code, exit := range want {
		if ExitCodes[code] != exit {
			t.Errorf("%s: exit %d, want %d", code, ExitCodes[code], exit)
		}
	}
	for c := nfnet.CodeUsage; c <= nfnet.CodeDirectRequired; c++ {
		if exit, ok := ExitCodes[c.String()]; ok && exit != int(c) {
			t.Errorf("nfnet code %s: exit %d, want %d", c, exit, int(c))
		}
	}
}

// TestExplainDirectRequired: an address served with no account that found
// no direct path says what happened and both ways out (an account on the
// serving side, networks where a direct path forms), and names
// --direct=off only when the user gave it (pubcheck 2026-11-18).
func TestExplainDirectRequired(t *testing.T) {
	t.Parallel()
	e := &nfnet.Error{Code: nfnet.CodeDirectRequired, Reason: relayv1.ErrorReason_ERROR_REASON_ACCOUNT_REQUIRED.String(), Message: "nf1: no direct path formed"}
	got := SessionOptions{}.errorEvent(e, nfnet.CodeUnreachable)
	if got.Code != "direct_required" || ExitCodes[got.Code] != 12 || !strings.Contains(got.Message, "nfltr login") || !strings.Contains(got.Message, "hole punching") {
		t.Fatalf("event %+v", got)
	}
	if strings.Contains(got.Message, "--direct") {
		t.Fatalf("names --direct, which the user did not give: %q", got.Message)
	}
	got = SessionOptions{directOff: true}.errorEvent(e, nfnet.CodeUnreachable)
	if !strings.Contains(got.Message, "--direct=off") {
		t.Fatalf("--direct=off given, not named: %q", got.Message)
	}
}

// TestCloseReason: a close event says why the session ended.
func TestCloseReason(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		parent, stopped bool
		err             error
		want            string
	}{
		{false, false, nil, "closed"},
		{false, true, nil, "signal"},
		{true, true, nil, "parent_gone"},
		{false, false, errors.New("cut"), "reset"},
		{false, false, &nfnet.Error{Code: nfnet.CodeDirectRequired}, "direct_required"},
	} {
		if got := closeReason(c.parent, c.stopped, c.err); got != c.want {
			t.Errorf("closeReason(%v, %v, %v) = %q, want %q", c.parent, c.stopped, c.err, got, c.want)
		}
	}
}

// TestDirectWait: an nf1 address still opening says once, on a terminal
// too, that it waits for a direct path and for how long; another target
// says nothing.
func TestDirectWait(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	o := SessionOptions{Target: transportcli.Dest{Fixed: &nfnet.Target{Kind: nfnet.AddressTarget}}, OpenTimeout: 60 * time.Second, Events: &Events{W: &b, Format: FormatNone}}
	w := o.directWait(time.Now())
	w(nfnet.Event{Kind: "path", Path: "relayed", Reason: "no_answer"})
	w(nfnet.Event{Kind: "path", Path: "relayed", Reason: "no_answer"})
	if got := b.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "no direct path yet (no_answer)") || !strings.Contains(got, "55s more") {
		t.Fatalf("waiting: %q", got)
	}
	// An address served with an account opens relayed: off (its service
	// takes no direct path) and no_socket come only from such a server
	// (relay client nfnet/nf1.go), so nothing waits.
	for _, reason := range []string{"off", "no_socket"} {
		b.Reset()
		o.directWait(time.Now())(nfnet.Event{Kind: "path", Path: "relayed", Reason: reason})
		if b.Len() != 0 {
			t.Fatalf("a relayed path (%s) of an address served with an account waited: %q", reason, b.String())
		}
	}
	b.Reset()
	o.Target = transportcli.Dest{Name: svcname.Name{Where: "home", Service: "db"}}
	o.directWait(time.Now())(nfnet.Event{Kind: "path", Path: "relayed"})
	if b.Len() != 0 {
		t.Fatalf("a service name waited: %q", b.String())
	}
}

func TestEventsFormats(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	e := &Events{W: &b, Format: FormatJSON}
	e.Emit(Event{Event: "open", Target: "home/db", Session: "s-1", E2EE: new(false)})
	var got map[string]any
	if err := json.Unmarshal(b.Bytes(), &got); err != nil || got["e2ee"] != false || got["time"] == "" || strings.Count(b.String(), "\n") != 1 {
		t.Fatalf("json event %q: %v", b.String(), err)
	}
	b.Reset()
	(&Events{W: &b, Format: FormatNone}).Emit(Event{Event: "open"})
	if b.Len() != 0 {
		t.Fatalf("none format printed %q for a non-error", b.String())
	}
	(&Events{W: &b, Format: FormatNone}).Emit(Event{Event: "error", Code: "auth", Message: "refused"})
	if !strings.Contains(b.String(), "auth: refused") {
		t.Fatalf("none format error %q", b.String())
	}
}

// TestEventsOpenSaysWhoCanRead: an open event's text says one of the two
// statements, pinned or not;
// the JSON keeps the bool.
func TestEventsOpenSaysWhoCanRead(t *testing.T) {
	t.Parallel()
	for e2e, want := range map[bool]string{
		true:  "open -> home/db (end to end: the relay can't read this)",
		false: "open -> home/db (the relay can read this)",
	} {
		if got := textLine(Event{Event: "open", Target: "home/db", E2EE: new(e2e)}); !strings.HasSuffix(got, want) {
			t.Errorf("open e2ee=%v: %q, want suffix %q", e2e, got, want)
		}
	}
}
