// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// A server the owner's code enrolled is filed under the owner and is not
// the owner's approval key (relay client/orgid ApproverOf): once the root
// names the owner an approver, which access invite does by default, the
// server still approves nothing, and nfltr access approve on it refuses
// before it signs, naming the owner's own machine.
func TestAccessApproveRefusedOnAServerOfTheOwner(t *testing.T) {
	//serial: runs the issuer service, which watches its directory at the wall clock
	h, relay := grantSetup(t)
	owner := ownerPerson(heldPolicy(t, h).OrgID)
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	srv := h.joinPerson(t, relay, "web-7", owner) // the owner's code: filed under the owner, no admin
	h.accessOK("invite", "web-1/web")             // no --approver: names the owner
	code, out, errs := bob.access("request", "web-1/web", "--for", "1h")
	if code != 0 {
		t.Fatalf("request: %d %s", code, errs)
	}
	id := requestID.FindStringSubmatch(out)[1]
	waitFor(t, "the status lists the request", func() bool { _, out, _ := srv.access("grants"); return strings.Contains(out, id) })
	const want = "machine web-7 was enrolled by the owner and approves nothing: approve on the owner's own machine (the one that ran nfltr org init); nothing was signed"
	for _, args := range [][]string{{"approve", "--yes", "--wait", "1s", id}, {"deny", "--wait", "1s", id}} {
		if code, out, errs := srv.access(args...); code == 0 || !strings.Contains(errs, want) {
			t.Fatalf("%s on a server of the owner: %d %q %q, want a refusal saying %q", args[0], code, out, errs, want)
		}
	}
	m, err := orgid.Load(filepath.Join(srv.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := m.Certificate()
	if err != nil {
		t.Fatal(err)
	}
	var nk *orgid.NotApprovalKeyError
	if err := m.Verifier().CheckCrossApprover(c.Leaf, "machine:web-1", "web", "person:eng@vendor.example"); !errors.As(err, &nk) {
		t.Fatalf("after access invite named the owner, web-7 approves a vendor's request: %v", err)
	}
}

// A grant says the end it has: an approval counts while its signer's
// certificate is valid, so a request for longer than that certificate
// lives is granted until the certificate's end, and approve says so.
func TestAccessApproveEndsWithTheSignersCertificate(t *testing.T) {
	//serial: runs the issuer service, which watches its directory at the wall clock
	h, relay := grantSetup(t)
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	alice := h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	h.accessOK("approvers", "web-1/web", "alice@example.com")
	code, out, errs := bob.access("request", "web-1/web", "--for", "48h")
	if code != 0 {
		t.Fatalf("request: %d %s", code, errs)
	}
	id := requestID.FindStringSubmatch(out)[1]
	waitFor(t, "the status lists the request", func() bool { _, out, _ := alice.access("grants"); return strings.Contains(out, id) })
	m, err := orgid.Load(filepath.Join(alice.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := m.Certificate()
	if err != nil {
		t.Fatal(err)
	}
	end := c.Leaf.NotAfter.UTC().Format(time.RFC3339)
	// Answered no, nothing past the question runs: the end was said before it.
	alice.env.confirm = func(string) (bool, error) { return false, nil }
	if code, _, errs := alice.access("approve", id); code != 1 || !strings.Contains(errs, "the grant ends at "+end) {
		t.Fatalf("approve answered no: %d %q, want the grant's end %s said before the question", code, errs, end)
	}
	alice.env.confirm = nil
	code, out, errs = alice.access("approve", "--yes", id)
	if code != 0 || !strings.Contains(out, "until "+end) {
		t.Fatalf("approve: %d %q %s, want a grant until alice's certificate's end %s", code, out, errs, end)
	}
	if want := "the grant ends at " + end + ", with this machine's certificate, before the 48h0m0s asked"; !strings.Contains(errs, want) {
		t.Fatalf("approve said %q, want %q", errs, want)
	}
	if want := "approve with a passkey on the approvals page (none yet: on the root's machine run nfltr access approvers --enrol alice@example.com --origin https://HOST --scope web-1/web)"; !strings.Contains(errs, want) {
		t.Fatalf("approve said %q, want the next step %q", errs, want)
	}
}

// A passkey approves no other organisation's request, so the next step
// for a vendor's longer grant is a new request, never the passkey.
func TestLongerGrantOfAVendorIsANewRequest(t *testing.T) {
	t.Parallel()
	got := longerGrant(orgpki.StatusGrantRequest{Where: "machine:web-1", Service: "web", VOrg: "v"}, "alice@example.com")
	if !strings.Contains(got, "they ask again and you approve again") || strings.Contains(got, "--enrol") {
		t.Fatalf("the next step is %q", got)
	}
}
