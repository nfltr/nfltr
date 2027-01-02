// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/nfltr/nfltr/relay/client/appenrol"
	"github.com/nfltr/nfltr/relay/client/appenrol/idptest"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// An approver entry the root made for machine:nas (a machine still to come)
// names the name an invited laptop called nas takes.
func TestFreeNameLeavesAnApproversPlace(t *testing.T) {
	t.Parallel()
	f := newLogFleet(t)
	f.append(t, f.log, orglog.OpApprovers, orglog.Approvers{Service: "ssh", Place: "machine:nas", Persons: []string{"owner@example.com"}})
	if got := FreeName(f.log, "nas"); got == "nas" {
		t.Error("an invited machine takes the name nas, which an approvers entry names")
	}
}

// relayName is what a relay takes as a machine's name (relaycore identity
// ValidMachineName): a DNS label.
var relayName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// NumberedName ends and gives valid names, whatever valid name it starts from.
func TestNumberedNamesAreValid(t *testing.T) {
	t.Parallel()
	for _, base := range []string{"a", "a-", "a--b", "box-2", "abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghij123", "a-------------------------------------------------------------b", "nfltr-"} {
		taken := map[string]bool{}
		for range 1200 {
			n := NumberedName(base, func(s string) bool { return taken[s] })
			if taken[n] || !relayName.MatchString(n) {
				t.Fatalf("%q after %d names: %q", base, len(taken), n)
			}
			taken[n] = true
		}
	}
}

// A person's machine whose host name an access rule names joins all the
// same, under the next number: the issuer keeps the name for the machine an
// admin adds, and the machine cannot read the rules before it is in.
func TestJoinTakesTheNextNumberForAKeptName(t *testing.T) {
	t.Parallel()
	f := newLogFleet(t)
	idp := idptest.New("alice@example.com")
	defer idp.Close()
	f.org.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
		check(t, iss.AddSignInRule(orgpki.SignInRule{ID: "people", Issuer: idp.URL, ClientIDs: []string{"nfltr"}, App: "nfltr", Groups: []string{"web"}}, f.clk.Now()))
		sp, err := orgpki.SignPolicy(f.org.rootKey, orgid.Policy{OrgID: iss.OrgID(), Number: 1, Rules: []orgid.Rule{
			{Who: "machine:laptop", Where: "machine:laptop-2", Service: "pg"}}})
		check(t, err)
		_, err = iss.TakePolicy(sp, f.clk.Now())
		check(t, err)
	})
	invite := f.invite(t, "alice@example.com")
	kr, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	_, ko, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	nonce, err := appenrol.Nonce(kr.Public(), ko.Public())
	check(t, err)
	pins := f.org.pins
	pins.Name = "laptop"
	c, err := JoinSignIn(f.ctx, f.relay, filepath.Join(t.TempDir(), "device"), pins, f.org.id, "people", idp.Token(idp.Claims("nfltr", nonce)), invite, ko, kr.Public(), hang, f.clk.Now)
	check(t, err)
	if c.Subject.CommonName != "laptop-3" {
		t.Errorf("a machine called laptop joins as %s, want laptop-3", c.Subject.CommonName)
	}
}
