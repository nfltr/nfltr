// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"errors"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// A code's redeem under a name the issuer revoked is refused, and answered,
// before its entry is appended (Enrol.tla reissue-revoked: a revoked name
// is never certified again). Before, the issuer certified
// the key, then HostCert refused the revoked name: the service answered
// nothing and read the request again in a loop, and the CRL would have
// listed the new serial with the name's others.
func TestRedeemUnderARevokedNameRefused(t *testing.T) {
	o := newLogOrg(t)
	c, _, err := o.redeem(t, o.code(t, o.owner, "db"), "db-1")
	if err != nil {
		t.Fatal(err)
	}
	o.must(t, o.root, orglog.OpMachineRemove, orglog.MachineRemove{Key: keyID(t, c.PublicKey)}) // the issuer revokes db-1 as it appends it
	before := len(o.iss.MemberLog())
	_, _, err = o.redeem(t, o.code(t, o.owner, "db"), "db-1")
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "new name") {
		t.Fatalf("a redeem as revoked db-1: %v, want refused naming a new name", err)
	}
	if n := len(o.iss.MemberLog()); n != before+1 { // the code's entry only, no redeem
		t.Fatalf("the member log grew by %d entries, want 1 (the code; the refused redeem not appended)", n-before)
	}
	if _, _, err := o.redeem(t, o.code(t, o.owner, "db"), "db-2"); err != nil {
		t.Fatalf("a new name: %v", err)
	}
}

// A code's redeem in groups outside the issuer's certificate is refused
// before its entry is appended, as a revoked name is. Before, the redeem
// was appended (the code spent, the name the log's) and only then was the
// leaf refused: the machine was in the member log without a certificate,
// and a new code for its name was refused as "in the organisation
// already" (found 2026-12-13 on a Windows laptop: an organisation whose issuer
// issues no group all).
func TestRedeemOutsideTheIssuersGroupsRefusedBeforeTheAppend(t *testing.T) {
	o := newLogOrg(t)
	ck := o.code(t, o.owner, "all")
	before := len(o.iss.MemberLog())
	_, _, err := o.redeem(t, ck, "win-laptop")
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "outside the issuer's policy") {
		t.Fatalf("a redeem in group all: %v, want refused outside the issuer's policy", err)
	}
	if n := len(o.iss.MemberLog()); n != before {
		t.Fatalf("the refused redeem was appended: the member log grew by %d", n-before)
	}
	if _, _, err := o.redeem(t, o.code(t, o.owner, "db"), "win-laptop"); err != nil {
		t.Fatalf("a code in group db for the same name: %v", err)
	}
}
