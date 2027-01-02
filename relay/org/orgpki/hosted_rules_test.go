// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/client/orgid"
)

// rules gives the issuer the root's rules number n: s may use a's pg, or
// nobody anything.
func (h *hostedOrg) rules(t *testing.T, n int64, allowed bool) {
	t.Helper()
	p := orgid.Policy{OrgID: h.iss.OrgID(), Number: n}
	if allowed {
		p.Rules = []orgid.Rule{{Who: "machine:s", Where: "machine:a", Service: "pg"}}
	}
	sp, err := SignPolicy(h.root, p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.iss.TakePolicy(sp, t0); err != nil {
		t.Fatal(err)
	}
}

// admits asks a, at now, to let the relay-renewed s use pg.
func (h *hostedOrg) admits(t *testing.T, r *orgid.Rules, now time.Time) error {
	t.Helper()
	c := h.renew(t, h.delegate, h.s, now.Add(-time.Minute), now.Add(time.Hour))
	_, err := orgid.AdmitClient(h.ver, r, []*x509.Certificate{c}, orgid.Checked{Name: "a", Groups: []string{"db"}}, []string{"pg"}, now)
	return err
}

// status gives r the issuer's status at `at`.
func (h *hostedOrg) status(t *testing.T, r *orgid.Rules, at time.Time) {
	t.Helper()
	s, err := h.iss.SignedStatus(at)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if took, err := r.Take(b, h.ver, at); !took || err != nil {
		t.Fatalf("status not taken: %v %v", took, err)
	}
}

// ruled is a hosted organisation whose version 2 lets s use a's pg, taken
// by the verifier with its stamp, and that instant.
func ruled(t *testing.T) (*hostedOrg, time.Time) {
	t.Helper()
	h, at := newHostedOrg(t), t0.Add(time.Minute)
	h.rules(t, 1, true)
	h.takeVersion(t, h.version(t, t0))
	h.stamp(t, t0, at)
	if err := h.admits(t, &orgid.Rules{}, at); err != nil {
		t.Fatalf("not admitted by the rule: %v", err)
	}
	return h, at
}

func refusedFor(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("not refused with %q: %v", want, err)
	}
}

// stamp-names-no-version: the root removed the rule and the relay has the
// version that says so, but keeps it from this machine. The first stamp
// made since ends the rule here, and the whole older member list with it,
// until the version comes. (Until now each stamp kept the rule alive, up to
// the version's end 7 days on.)
func TestRemovedRuleEndsWithTheNextStamp(t *testing.T) {
	t.Parallel()
	h, at := ruled(t)
	h.rules(t, 2, false)
	next := h.version(t, at) // the relay takes it, and keeps it back
	for _, d := range []time.Duration{time.Minute, time.Hour, 24 * time.Hour, orghosted.DelegationLife - time.Hour} {
		now := at.Add(d)
		h.stamp(t, t0, now)
		refusedFor(t, h.admits(t, &orgid.Rules{}, now), "holds version 3 of the organisation's rules and members, and this machine only 2")
		c := h.renew(t, h.delegate, h.s, now.Add(-time.Minute), now.Add(time.Hour))
		if _, err := h.ver.Check(c, nil, orgid.Peer{}, now); err == nil {
			t.Fatalf("%v on: a member admitted by a list the root replaced", d)
		}
		if named, held := h.ver.HostedBehind(now); named != 3 || held != 2 {
			t.Fatalf("behind: names %d, holds %d", named, held)
		}
	}
	now := at.Add(time.Hour)
	h.takeVersion(t, next)
	if named, _ := h.ver.HostedBehind(now); named != 0 {
		t.Fatalf("still behind version %d", named)
	}
	refusedFor(t, h.admits(t, &orgid.Rules{}, at.Add(orghosted.DelegationLife-time.Hour)), "no access rule lets s use a/pg")
}

// rules-a-day: with the stamps kept back too, the version's rules end an
// hour after the last one; the certificate itself stands for its day.
func TestHostedRulesEndAnHourAfterTheStamp(t *testing.T) {
	t.Parallel()
	h, at := ruled(t)
	if err := h.admits(t, &orgid.Rules{}, at.Add(orgid.RulesLife-time.Second)); err != nil {
		t.Fatalf("inside the hour: %v", err)
	}
	late := at.Add(orgid.RulesLife)
	refusedFor(t, h.admits(t, &orgid.Rules{}, late), orgid.StampStale)
	c := h.renew(t, h.delegate, h.s, late.Add(-time.Minute), late.Add(time.Hour))
	if _, err := h.ver.Check(c, nil, orgid.Peer{}, late); err != nil {
		t.Fatalf("the certificate, inside its stamp's day: %v", err)
	}
}

// The session a rule opens ends with the stamp's hour, and the shell a rule
// gives too.
func TestHostedSessionEndsWithTheStampsHour(t *testing.T) {
	t.Parallel()
	h, at := ruled(t)
	c := h.renew(t, h.delegate, h.s, at.Add(-time.Minute), at.Add(20*time.Hour))
	self := orgid.Checked{Name: "a", Groups: []string{"db"}}
	until, err := orgid.AdmitClient(h.ver, &orgid.Rules{}, []*x509.Certificate{c}, self, []string{"pg"}, at.Add(10*time.Minute))
	if err != nil || !until.Equal(at.Add(orgid.RulesLife)) {
		t.Fatalf("admitted until %v (%v), not an hour after the stamp of %v", until, err, at)
	}
	if until, err = orgid.AdmitShell(h.ver, &orgid.Rules{}, orgid.Checked{Name: "s"}, self, "pg", at.Add(10*time.Minute)); err != nil || !until.Equal(at.Add(orgid.RulesLife)) {
		t.Fatalf("a shell until %v (%v)", until, err)
	}
}

// status-ignored: the issuer's status already told this machine the rule is
// gone; the version the relay goes on serving still has it, under stamps
// that say it is the newest.
func TestRemovedRuleInTheStatusEndsItInTheVersionToo(t *testing.T) {
	t.Parallel()
	h, at := ruled(t)
	h.rules(t, 2, false)
	var r orgid.Rules
	h.status(t, &r, at)
	refusedFor(t, h.admits(t, &r, at), "no access rule lets s use a/pg")
	if _, err := orgid.AdmitShell(h.ver, &r, orgid.Checked{Name: "s"}, orgid.Checked{Name: "a"}, "pg", at); err == nil {
		t.Fatal("a shell by the removed rule")
	}
	// A restart after the status lapsed leaves its number only.
	dir := t.TempDir()
	if err := orgid.KeepMarks(dir, h.ver, &r); err != nil {
		t.Fatal(err)
	}
	var again orgid.Rules
	if err := orgid.LoadMarks(dir, h.ver, &again); err != nil {
		t.Fatal(err)
	}
	refusedFor(t, h.admits(t, &again, at), "signed access rules 2, by an admin's checkpoint or its own signature, and this machine holds only 1")
}

// A change that keeps the rule, or brings it, cuts nobody while the version
// is on its way: the status's rules are the root's too.
func TestNewerStatusRulesAdmitARelayRenewedMachine(t *testing.T) {
	t.Parallel()
	h, at := ruled(t)
	h.rules(t, 2, true)
	var r orgid.Rules
	h.status(t, &r, at)
	if err := h.admits(t, &r, at); err != nil {
		t.Fatalf("the rule kept by the change: %v", err)
	}
	h.rules(t, 3, false)
	h.takeVersion(t, h.version(t, at))
	refusedFor(t, h.admits(t, &r, at), "no access rule lets") // and the version's when it is the newer
}

// older-stamp, forgets-stamp: an earlier stamp, naming the version this
// machine holds, replaces no later one; nor does a restart forget it.
func TestAnEarlierStampBringsNoOlderVersionBack(t *testing.T) {
	t.Parallel()
	h := newHostedOrg(t)
	file := filepath.Join(t.TempDir(), "delegation.json")
	if err := h.ver.UseHosted(file); err != nil {
		t.Fatal(err)
	}
	h.takeVersion(t, h.version(t, t0))
	crl, err := h.iss.CRL(t0)
	if err != nil {
		t.Fatal(err)
	}
	over := func(at time.Time) orghosted.StampAnswer {
		return h.stampOver(t, h.delegate, crl, h.iss.Cert().Raw, at)
	}
	early := over(t0.Add(time.Minute)) // names version 2
	h.version(t, t0)
	late := over(t0.Add(2 * time.Minute)) // names version 3
	now := t0.Add(3 * time.Minute)
	for _, a := range []orghosted.StampAnswer{late, early} {
		if err := h.ver.TakeStamp(a, now); err != nil {
			t.Fatal(err)
		}
	}
	if named, _ := h.ver.HostedBehind(now); named != 3 {
		t.Fatalf("an earlier stamp taken after the later: behind %d", named)
	}
	if err := h.ver.UseHosted(file); err != nil { // as a fresh process opens it
		t.Fatal(err)
	}
	if named, _ := h.ver.HostedBehind(now); named != 3 {
		t.Fatalf("forgotten at a restart: behind %d", named)
	}
}

// A number no root signed, named once by a relay that lied, shuts nobody
// out for good: the next honest stamp stands.
func TestAForgedVersionNumberDoesNotStay(t *testing.T) {
	t.Parallel()
	h, at := ruled(t)
	n := h.n
	h.n = 1 << 60
	h.stamp(t, t0, at.Add(time.Minute))
	if err := h.admits(t, &orgid.Rules{}, at.Add(time.Minute)); err == nil {
		t.Fatal("admitted under a stamp that names a newer version")
	}
	h.n = n
	h.stamp(t, t0, at.Add(2*time.Minute))
	if err := h.admits(t, &orgid.Rules{}, at.Add(2*time.Minute)); err != nil {
		t.Fatalf("shut out after the honest stamp: %v", err)
	}
}

// The relay's stamp of before v2.1.139 names no version: it is refused
// whole, and the error says which side to update.
func TestStampWithoutAVersionRefused(t *testing.T) {
	t.Parallel()
	h, at := ruled(t)
	a := h.stampOf(t, h.delegate, t0, at.Add(time.Minute))
	old := append([]byte("nfltr-org-crlstamp-v1\x00"), a.Stamp.Body...)
	a.Stamp.Sig = ed25519.Sign(h.delegate, old)
	refusedFor(t, h.ver.TakeStamp(a, at.Add(time.Minute)), "a relay older than v2.1.139 signs another: it must be updated")
	h.n = 0
	refusedFor(t, h.ver.TakeStamp(h.stampOf(t, h.delegate, t0, at.Add(time.Minute)), at.Add(time.Minute)), "no version")
}
