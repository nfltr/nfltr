// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package orgclitest makes an organisation's issuer directory for tests,
// as nfltr org init writes it.
package orgclitest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// WriteOrg makes the issuer directory dir of a new organisation whose
// issuer may issue groups (its root's key is not kept: no test signs with
// it after init), with no access rules.
func WriteOrg(t testing.TB, dir string, groups ...string) { WriteOrgAllowing(t, dir, nil, groups...) }

// WriteOrgAllowing is WriteOrg with rules as the root's access policy
// (nfltr access allow), taken by the issuer and carried in its status.
func WriteOrgAllowing(t testing.TB, dir string, rules []orgid.Rule, groups ...string) {
	t.Helper()
	now := time.Now()
	rk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id, err := orgpki.OrgID(rk.Public())
	if err != nil {
		t.Fatal(err)
	}
	root, _ := orgpki.NewRoot(rk, id, now)
	_, recKey, _ := ed25519.GenerateKey(rand.Reader)
	rec, _ := orgpki.NewRecovery(recKey, id, now)
	ipub, ikey, _ := ed25519.GenerateKey(rand.Reader)
	ic, _ := orgpki.CertifyIssuer(root, rk, ipub, groups, now)
	lines, err := orgpki.Genesis(root, rec, "test", orgpki.RootFile, ic, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
		t.Fatal(err)
	}
	if err := orgissuer.WriteKey(filepath.Join(dir, orgissuer.IssuerKeyFile), orgissuer.PEMIssuer, ikey, true); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, orgissuer.LogFile), append(bytes.Join(lines, []byte("\n")), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if rules == nil {
		return
	}
	sp, err := orgpki.SignPolicy(rk, orgid.Policy{OrgID: id, Number: 1, Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	s, err := orgissuer.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.TakePolicy(sp, now); err != nil {
		t.Fatal(err)
	}
}

// FirstMember is a new organisation's member log as nfltr org init signs
// it with root: its genesis (recovery recKey and a second), the owner a
// person, and a code for the owner's machine in groups, whose key it
// returns.
func FirstMember(t testing.TB, root crypto.Signer, orgID string, recKey ed25519.PrivateKey, groups []string, now time.Time) ([][]byte, ed25519.PrivateKey) {
	t.Helper()
	_, r2, _ := ed25519.GenerateKey(rand.Reader)
	g, err := orgpki.MemberLogGenesis(root, orgID, "test", [2]crypto.PublicKey{recKey.Public(), r2.Public()}, now)
	if err != nil {
		t.Fatal(err)
	}
	ch := [][]byte{g}
	sign := func(s crypto.Signer, op string, body any) {
		first, _ := orglog.Parse(ch[0])
		last, _ := orglog.Parse(ch[len(ch)-1])
		line, err := orgpki.SignLogEntry(s, first.ID(), last.ID(), last.N, op, body, now)
		if err != nil {
			t.Fatal(err)
		}
		ch = append(ch, line)
	}
	owner := orgpki.OwnerPerson(orgID)
	sign(root, orglog.OpPersonAdd, orglog.PersonAdd{Email: owner})
	cpub, code, _ := ed25519.GenerateKey(rand.Reader)
	k, err := orglog.EncodeKey(cpub)
	if err != nil {
		t.Fatal(err)
	}
	sign(root, orglog.OpCode, orglog.Code{Key: k, Person: owner, Names: []string{"*"}, May: orglog.Powers(), Groups: append([]string{}, groups...), Expires: now.Add(time.Hour).UTC().Format(time.RFC3339)})
	return ch, code
}
