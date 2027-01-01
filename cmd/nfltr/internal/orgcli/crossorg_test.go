// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// TestVendorAccessGuideBounds: the public guide's vendor access bounds
// are the code's: a grant at most 7 days after its signing
// (orgid.MaxCrossGrantLife), a withheld revoke or removal within each
// side's CRL life (orgpki.CRLLife, 24 h; relay client/orgid
// TestCrossGrantRefusalReasons, TestCrossGrantSessionEndsAtTheWindow).
func TestVendorAccessGuideBounds(t *testing.T) {
	guide, err := os.ReadFile("../../../../docs/guides/org-enrolment.md")
	if err != nil {
		t.Fatal(err)
	}
	if orgid.MaxCrossGrantLife != 7*24*time.Hour || orgpki.CRLLife != 24*time.Hour {
		t.Fatalf("the bounds changed (grant %s, CRL %s): update docs/guides/org-enrolment.md's Vendor access", orgid.MaxCrossGrantLife, orgpki.CRLLife)
	}
	for _, claim := range []string{"no later than the approving machine's certificate: a day at most", "within 24 h (your CRL's life)", "within 24 h (the vendor's CRL's life)"} {
		if !strings.Contains(string(guide), claim) {
			t.Errorf("the guide's Vendor access does not say %q", claim)
		}
	}
}

// TestCheckVendor: the approver's machine signs a vendor's request only
// when the organisation id it shows is the one its genesis entry names.
func TestCheckVendor(t *testing.T) {
	if err := checkVendor(orgpki.StatusGrantRequest{ID: "r-1"}); err != nil {
		t.Fatalf("a member's request: %v", err)
	}
	r := orgpki.StatusGrantRequest{ID: "r-2", VOrg: "aa", VID: "o-x", Genesis: `{"v":1}`}
	if err := checkVendor(r); err == nil || !strings.Contains(err.Error(), "nothing was signed") {
		t.Fatalf("a request whose genesis entry names no id: %v", err)
	}
}
