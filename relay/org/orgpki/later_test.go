// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
)

// withLater is body, a JSON object, with a field that no release knows yet.
func withLater(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return append(b[:len(b)-1], `,"later":{"x":1}}`...)
}

// The signed status and the root's access policy: a field of a later release
// is passed over, in a person, a rule and at the top. A body whose field a
// reader must know goes under another signing prefix, and is refused.
func TestLaterFieldOfASignedBody(t *testing.T) {
	t.Parallel()
	o := newOrg(t)
	o.enrol(t, "web-1", "web")
	policy := func(prefix string) orgid.SignedPolicy {
		rule := json.RawMessage(withLater(t, orgid.Rule{Who: "group:web", Where: "group:db", Service: "pg"}))
		body := withLater(t, map[string]any{"org_id": o.iss.OrgID(), "number": 1, "rules": []any{rule}})
		sum := sha256.Sum256(append([]byte(prefix), body...))
		sig, err := o.root.Sign(rand.Reader, sum[:], crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		return orgid.SignedPolicy{Body: body, Sig: sig}
	}
	status := func(prefix string) SignedStatus {
		s, err := o.iss.SignedStatus(t0)
		if err != nil {
			t.Fatal(err)
		}
		var st map[string]any
		if err := json.Unmarshal(s.Body, &st); err != nil {
			t.Fatal(err)
		}
		st["people"] = []any{json.RawMessage(withLater(t, Person{Email: "ana@example.com", LeftAt: t0}))}
		body := withLater(t, st)
		sig, err := o.iss.key.Sign(rand.Reader, append([]byte(prefix), body...), crypto.Hash(0))
		if err != nil {
			t.Fatal(err)
		}
		return SignedStatus{Body: body, Sig: sig}
	}
	if p, err := orgid.VerifyPolicy(policy(orgid.PolicyPrefix), o.rootCrt, o.iss.OrgID()); err != nil || len(p.Rules) != 1 || p.Rules[0].Service != "pg" {
		t.Errorf("a policy with a later field: %+v, %v", p, err)
	}
	if _, err := orgid.VerifyPolicy(policy("nfltr-org-policy-v2\x00"), o.rootCrt, o.iss.OrgID()); !errors.Is(err, orgid.ErrPolicy) {
		t.Errorf("a policy of a later kind: %v, want ErrPolicy", err)
	}
	if st, _, err := VerifyStatus(status(statusPrefix), o.rootCrt); err != nil || len(st.People) != 1 || !st.People[0].LeftAt.Equal(t0) || len(st.Members) != 1 {
		t.Errorf("a status with a later field: %+v, %v", st, err)
	}
	if _, _, err := VerifyStatus(status("nfltr-org-status-v2\x00"), o.rootCrt); !errors.Is(err, ErrStatus) {
		t.Errorf("a status of a later kind: %v, want ErrStatus", err)
	}
	if _, ok := o.iss.key.Public().(ed25519.PublicKey); !ok {
		t.Fatal("the issuer's key is of another kind: the statuses above were refused for that")
	}
}

// A status dates the newest MaxStatusLeft leaves; who left before them stays
// listed. The dates are the first that a status too large gives up, and one
// that fits without them says nothing is missing.
func TestLeavesInAStatusAreBounded(t *testing.T) {
	t.Parallel()
	full := func() *Status {
		st := &Status{OrgID: "acme"}
		for n := range MaxStatusLeft + 50 {
			st.People = append(st.People, Person{Email: fmt.Sprintf("p-%04d@example.com", n), Role: "member", LeftAt: t0.Add(time.Duration(n) * time.Minute)})
		}
		return st
	}
	size := func(st *Status) int {
		b, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		return len(b)
	}
	st := full()
	before := size(st)
	if freed := st.keepLeft(MaxStatusLeft); before-freed != size(st) {
		t.Errorf("%d bytes said to be freed, %d were", freed, before-size(st))
	}
	for n, p := range st.People {
		if p.LeftAt.IsZero() != (n < 50) {
			t.Fatalf("%s: left at %v, want the oldest 50 with no date", p.Email, p.LeftAt)
		}
	}
	bare := full()
	bare.keepLeft(0)
	if err := st.fit(size(bare)); err != nil || st.Truncated || len(st.People) != MaxStatusLeft+50 || size(st) != size(bare) {
		t.Errorf("fit: %v, truncated %v, %d people in %d bytes, want each of them with no date in %d", err, st.Truncated, len(st.People), size(st), size(bare))
	}
}
