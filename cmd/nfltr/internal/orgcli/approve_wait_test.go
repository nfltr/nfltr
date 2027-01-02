// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/org/orgenrol"
)

// onWrite calls f once what was written to it contains want.
type onWrite struct {
	bytes.Buffer
	want string
	f    func()
}

func (w *onWrite) Write(b []byte) (int, error) {
	n, err := w.Buffer.Write(b)
	if w.f != nil && strings.Contains(w.String(), w.want) {
		w.f()
		w.f = nil
	}
	return n, err
}

// approve of a request not listed yet says at once what it looks for and
// how long, and takes the request that is listed while it looks: the relay
// lists it here only once that was said. An id no request has is refused
// without that wait.
func TestApproveSaysWhatItLooksFor(t *testing.T) {
	t.Parallel()
	h, relay := grantSetup(t)
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	alice := h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	h.accessOK("approvers", "web-1/web", "alice@example.com")
	stale := &staleStatus{approveRelay: relay}
	alice.env.mailbox = func() (orgenrol.Mailbox, error) { return stale, nil }
	waitFor(t, "the status carries the approvers", func() bool { return len(relay.policyOf(t).Approvers) == 1 })
	stale.mu.Lock()
	stale.held, _ = relay.OrgStatus(t.Context(), "")
	stale.mu.Unlock()
	code, out, errs := bob.access("request", "web-1/web", "--reason", "INC-1")
	if code != 0 {
		t.Fatalf("request: %d %s", code, errs)
	}
	id := requestID.FindStringSubmatch(out)[1]
	if !strings.HasSuffix(out, "\n  nfltr access approve "+id+"\n") {
		t.Errorf("request: %q, want the approver's line alone", out)
	}

	for _, bad := range []string{id[:len(id)-1], id + "x", "r-", strings.TrimPrefix(id, "r-")} {
		if code, _, errs := alice.access("approve", "--yes", bad); code != 1 || !strings.Contains(errs, "not a whole request id") || !strings.Contains(errs, "nfltr access grants") || strings.Contains(errs, "looking for it") {
			t.Errorf("approve %s: %d %s", bad, code, errs)
		}
	}

	said := &onWrite{want: "request " + id + " is not listed yet: looking for it for up to 30s", f: func() {
		stale.mu.Lock()
		stale.held = nil
		stale.mu.Unlock()
	}}
	e := alice.env
	var stdout bytes.Buffer
	e.stdout, e.stderr = &stdout, io.Writer(said)
	if code := runAccess([]string{"approve", "--yes", id}, e); code != 0 || said.f != nil || !strings.Contains(stdout.String(), "request "+id+" approved") {
		t.Fatalf("approve as the request arrives: %d %q %s", code, stdout.String(), said.String())
	}
}

// approversLines checks out, nfltr access grants' text and JSON, for the
// approver's line of each of the requests ids, which all wait.
func approversLines(t *testing.T, h *harness, ids ...string) {
	t.Helper()
	_, text, _ := h.access("grants")
	_, raw, _ := h.access("grants", "--json")
	var got struct {
		Asked []struct{ ID, Approve string }
	}
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	var want, lines []string
	for _, id := range ids {
		want = append(want, "nfltr access approve "+id)
		if !strings.Contains(text, "\n  nfltr access approve "+id+"\n") {
			t.Errorf("no line of its own for %s: %q", id, text)
		}
	}
	for _, a := range got.Asked {
		lines = append(lines, a.Approve)
	}
	if !slices.Equal(lines, want) {
		t.Errorf("--json: %q, want %q", lines, want)
	}
}

// What is no code and no invite is told how each starts; a damaged invite
// is told of the invite.
func TestJoinNamesWhatACodeStartsWith(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	for in, want := range map[string]bool{"hello": true, "": true, "nfltr-join-v": true, "invite nfltr-org-invite-v1.x root": false} {
		var errb bytes.Buffer
		e := h.env
		e.stdin, e.stdout, e.stderr = strings.NewReader(in), io.Discard, &errb
		if code := runJoin([]string{"--code-file", "-"}, e); code != 1 || strings.Contains(errb.String(), "starts with "+MachineCodePrefix) != want || !strings.Contains(errb.String(), "invite nfltr-org-invite-v1.") {
			t.Errorf("join with %q: %d %s", in, code, errb.String())
		}
	}
}
