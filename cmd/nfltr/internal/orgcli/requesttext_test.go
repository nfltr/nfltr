// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// A request's place, service and reason are its requester's words: whatever
// they hold, the approver's list keeps one line a request, and no character
// of them acts on the terminal, in the list and before the question.
func TestRequesterCannotWriteTheApproversTerminal(t *testing.T) {
	//serial: the grant harness runs an issuer on the real clock
	const erase = "\r\x1b[2K\n\u202e"
	h, relay := grantSetup(t)
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	alice := h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	if code, _, errs := h.access("approvers", "web-1/web", "alice@example.com"); code != 0 {
		t.Fatalf("approvers: %d %s", code, errs)
	}
	waitFor(t, "the status carries the approvers", func() bool { return len(relay.policyOf(t).Approvers) == 1 })
	v, err := readMember(t.Context(), bob.env)
	if err != nil {
		t.Fatal(err)
	}
	sent := 0
	for id, a := range map[string]orgpki.GrantAct{
		"r-reason-00000001":  {Where: "machine:web-1", Service: "web", Reason: "INC-1" + erase},
		"r-service-00000001": {Where: "machine:web-1", Service: "web" + erase, Reason: "INC-1"},
		"r-where-0000000001": {Where: "machine:web-1" + erase, Service: "web", Reason: "INC-1"},
	} {
		a.Act, a.ID, a.ForS = orgpki.GrantAsk, id, 3600
		if _, err := v.send(t.Context(), bob.env, a, 10*time.Second); err != nil {
			t.Logf("%s: the issuer refuses it: %v", id, err)
			continue
		}
		sent++
		waitFor(t, "the status lists the request", func() bool { _, out, _ := alice.access("grants", "--json"); return strings.Contains(out, id) })
		_, out, _ := alice.access("grants")
		if lines := strings.Count(out, "\n"); lines != sent || rawTerminal(strings.ReplaceAll(out, "\n", " ")) {
			t.Errorf("%s: %d requests are listed as %d lines: %q", id, sent, lines, out)
		}
		_, _, errs := alice.access("approve", id)
		first, _, _ := strings.Cut(errs, "\n")
		if rawTerminal(strings.ReplaceAll(errs, "\n", " ")) || !strings.Contains(first, "INC-1") && !strings.Contains(first, "no machine and no service is written as") {
			t.Errorf("%s: approve says %q", id, errs)
		}
	}
	if v, err = readMember(t.Context(), alice.env); err != nil {
		t.Fatal(err)
	}
	for _, r := range shownRequests(v.st.Requests) {
		if rawTerminal(r.Who + r.Where + r.Service + r.Reason) {
			t.Errorf("the approvals page is given %q", r.Who+r.Where+r.Service+r.Reason)
		}
	}
}
