// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgaudit"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

func (h *harness) access(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	e := h.env
	e.stdout, e.stderr = &out, &errb
	return runAccess(args, e), out.String(), errb.String()
}

func (h *harness) accessOK(args ...string) string {
	h.t.Helper()
	code, out, errs := h.access(args...)
	if code != 0 {
		h.t.Fatalf("nfltr access %s: exit %d: %s", strings.Join(args, " "), code, errs)
	}
	return out
}

// policyOf is the access policy the relay's status copy carries, checked
// under the organisation's root (Number 0: none).
func (r *approveRelay) policyOf(t *testing.T) orgid.Policy {
	t.Helper()
	r.mu.Lock()
	data := r.status
	r.mu.Unlock()
	var s orgpki.SignedStatus
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	st, _, err := orgpki.CheckStatusSignature(s)
	if err != nil || st.Policy == nil {
		return orgid.Policy{}
	}
	var p orgid.Policy
	if err := json.Unmarshal(st.Policy.Body, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// nfltr access allow and remove on the root's machine:
// each is one
// root signature over the whole policy under the next number, which the
// issuer takes from the drop box and carries in its status; a name is
// typed by the status (a member machine, an issuer group, a person); the
// same allow twice signs nothing; a copy the relay held back is refused
// at the issuer (the number is not above the one it holds) and nothing
// changes.
func TestAccessAllowAndRemoveSignTheRules(t *testing.T) {
	h, relay, _, _ := approveSetup(t)
	if code, out, errs := h.access("list"); code != 0 || !strings.Contains(out, "no rules") {
		t.Fatalf("list before any rule: %d %q %s", code, out, errs)
	}
	stale := func() []byte { relay.mu.Lock(); defer relay.mu.Unlock(); return relay.status }()
	if code, out, errs := h.access("allow", "web", "web-1/pg"); code != 0 || out != accessDone+"\n" {
		t.Fatalf("allow: %d %q %s", code, out, errs)
	}
	if n := relay.policyOf(t).Number; n != 1 { // allow returned once the copy carried them
		t.Fatalf("the relay's copy right after allow: rules number %d, want 1", n)
	}
	want := orgid.Rule{Who: "group:web", Where: "machine:web-1", Service: "pg"}
	if p := relay.policyOf(t); len(p.Rules) != 1 || p.Rules[0] != want {
		t.Fatalf("rules %+v, want %+v", p.Rules, want)
	}
	if _, out, _ := h.access("list"); !strings.Contains(out, "group:web may use machine:web-1/pg") {
		t.Fatalf("list: %q", out)
	}
	if code, out, _ := h.access("allow", "group:web", "machine:web-1/pg"); code != 0 || !strings.Contains(out, "nothing was signed") {
		t.Fatalf("the same allow again: %d %q", code, out)
	}
	for _, args := range [][]string{
		{"allow", "nobody", "web-1/pg"},
		{"allow", "web", "alice@example.com/pg"},
		{"allow", "web", "web-1"},
		{"allow", "web", "web-1/a b"},
	} {
		if code, _, _ := h.access(args...); code != 2 {
			t.Errorf("%q: exit %d, want a usage refusal", args, code)
		}
	}

	// The relay serves the status from before the rule: the root signs
	// number 1 again, which the issuer refuses (a copy held back for good:
	// the wait for it to carry the issuer's rules ends at copyWait).
	old := copyWait
	copyWait = time.Second
	t.Cleanup(func() { copyWait = old })
	relay.mu.Lock()
	current := relay.status
	relay.status, relay.fixed = stale, true
	relay.mu.Unlock()
	h.env.confirm = func(string) (bool, error) { return true, nil } // alice has not joined: the owner says allow anyway
	if code, _, errs := h.access("allow", "alice@example.com", "web/*"); code != 1 || !strings.Contains(errs, "newer than the relay's copy") {
		t.Fatalf("allow on a held-back copy: %d %s", code, errs)
	}
	relay.mu.Lock()
	relay.status, relay.fixed = current, false
	relay.mu.Unlock()

	if code, out, errs := h.access("remove", "web", "web-1/pg"); code != 0 || out != accessDone+"\n" {
		t.Fatalf("remove: %d %q %s", code, out, errs)
	}
	if p := relay.policyOf(t); p.Number != 2 || len(p.Rules) != 0 {
		t.Fatalf("the relay's copy right after remove: %+v", p)
	}
	if code, _, errs := h.access("remove", "web", "web-1/pg"); code != 1 || !strings.Contains(errs, "no rule lets") {
		t.Fatalf("remove of no rule: %d %s", code, errs)
	}
}

// nfltr access allow stopped after it sent the rules to an issuer that was
// down, and run again before the issuer, back, put the status with them
// on the relay (journey interrupts, red in 4 make ci runs): the re-run
// reads the copy from before, signs the same rules under the same number,
// and the issuer refuses them as held. It finishes: the rules it signed
// are the ones in force.
func TestAccessAllowAgainAfterAnInterruptedSend(t *testing.T) {
	h, relay, _, _ := approveSetup(t)
	stale := func() []byte { relay.mu.Lock(); defer relay.mu.Unlock(); return relay.status }()
	if code, out, errs := h.access("allow", "web", "web-1/pg"); code != 0 { // the interrupted run's send
		t.Fatalf("allow: %d %q %s", code, out, errs)
	}
	relay.mu.Lock()
	relay.stale, relay.staleReads = stale, 1 // the re-run reads the copy from before
	relay.mu.Unlock()
	if code, out, errs := h.access("allow", "web", "web-1/pg"); code != 0 || out != accessDone+"\n" {
		t.Fatalf("allow run again: %d %q %s", code, out, errs)
	}
	if p := relay.policyOf(t); p.Number != 1 || len(p.Rules) != 1 {
		t.Fatalf("the relay's copy after the re-run: %+v", p)
	}
}

// Two nfltr access allow at once (an end-to-end login test, red once
// under load): the issuer answers the first before its
// next round puts the status with rules number 1 on the relay, so the
// second read the copy at 0, signed number 1 again and was refused "run
// again". The first allow now returns once the copy carries its rules.
func TestAccessAllowTwiceAtOnce(t *testing.T) {
	h, relay, _, _ := approveSetup(t)
	relay.mu.Lock()
	relay.lag = 500 * time.Millisecond
	relay.mu.Unlock()
	for _, where := range []string{"web-1/pg", "web-1/ssh"} {
		if code, out, errs := h.access("allow", "web", where); code != 0 || out != accessDone+"\n" {
			t.Fatalf("allow web %s: %d %q %s", where, code, out, errs)
		}
	}
	if p := relay.policyOf(t); p.Number != 2 || len(p.Rules) != 2 {
		t.Fatalf("the relay's copy right after the second allow: %+v", p)
	}
}

// An issuer that takes the rules while the relay's copy stays behind
// (its put refused): allow still says done, and names the lag and the
// command that shows when it is over.
func TestAccessAllowCopyBehindSaysSo(t *testing.T) {
	h, relay, _, _ := approveSetup(t)
	old := copyWait
	copyWait = time.Second
	t.Cleanup(func() { copyWait = old })
	relay.mu.Lock()
	relay.fixed = true
	relay.mu.Unlock()
	behind := copyBehind.Load()
	code, out, errs := h.access("allow", "web", "web-1/pg")
	if n := copyBehind.Add(-1); n != behind { // the one the net caught here: TestMain counts the rest
		t.Errorf("the copy found behind %d times, want once", n-behind+1)
	}
	if code != 0 || out != accessDone+"\n" || !strings.Contains(errs, "The issuer took rules number 1; the relay's copy of its status does not show them yet") || !strings.Contains(errs, "nfltr access list shows them once it does") {
		t.Fatalf("allow with the copy behind: %d %q %s", code, out, errs)
	}
}

// A root rotation (nfltr org rotate, the recovery key) keeps the access
// rules: the new root signs again, in the same act, the policy the old
// root signed, so the status after the rotation carries them under the
// root the machines now pin, and the owner's next change numbers on from
// them (nfltr-relay's spec/GroupMirror.tla Rotate, RulesUnderRoot,
// RotateKeepsRules; smoke-test-org-enrol's rotate step
// found every session refused under the new root).
func TestAccessRulesSurviveARootRotation(t *testing.T) {
	h, relay, _, _ := approveSetup(t)
	if code, out, errs := h.access("allow", "web", "web-1/pg"); code != 0 {
		t.Fatalf("allow: %d %q %s", code, out, errs)
	}
	if n := relay.policyOf(t).Number; n != 1 { // allow returned once the copy carried them
		t.Fatalf("the relay's copy right after allow: rules number %d, want 1", n)
	}
	rec := bothKeys(t, filepath.Join(h.tmp, "rec.key"))
	h.setNow(h.clock().Add(time.Hour))
	if code, _, errs := h.run(rec, "rotate", "--recovery-key-file", "-"); code != 0 {
		t.Fatalf("rotate: exit %d %s", code, errs)
	}
	var out string
	waitFor(t, "the status under the new root carries the rules", func() bool {
		_, out, _ = h.access("list")
		return strings.Contains(out, "rules number 1") && strings.Contains(out, "group:web may use machine:web-1/pg")
	})
	if code, out, errs := h.access("allow", "web", "web-1/redis"); code != 0 {
		t.Fatalf("allow after the rotation: %d %q %s", code, out, errs)
	}
	waitFor(t, "the status carries rules number 2", func() bool { return relay.policyOf(t).Number == 2 })
}

// The words of allow: the root's prompt asks the rule
// as a question, the result is one line, and neither names the
// organisation's id or rule numbers.
func TestAccessPlainWords(t *testing.T) {
	for _, c := range []struct {
		allow bool
		r     orgid.Rule
		want  string
	}{
		{true, orgid.Rule{Who: "group:all", Where: "machine:work-laptop", Service: "hello"}, "Allow group all to use work-laptop/hello? Passphrase: "},
		{true, orgid.Rule{Who: "person:ana@example.com", Where: "group:db", Service: "pg"}, "Allow ana@example.com to use pg on every machine of group db? Passphrase: "},
		{false, orgid.Rule{Who: "machine:ci-1", Where: "machine:web-1", Service: "*"}, "Remove the rule that lets machine ci-1 use web-1/*? Passphrase: "},
	} {
		if got := rootPrompt(accessQuestion(c.allow, c.r)); got != c.want {
			t.Errorf("prompt %q, want %q", got, c.want)
		}
	}
	if accessDone != "Done. Machines learn it within 30 seconds, within 10 minutes if the relay withholds the push, and within 1 hour if a relay replays an older status (clients from v2.1.104; earlier clients up to 24 hours)." {
		t.Errorf("result %q", accessDone)
	}
	checkPlainWords(t, "nfltr access allow", accessDone)
	if got := rootPrompt("renew the issuer (30 days)"); got != "Passphrase of the organisation root, to renew the issuer (30 days): " {
		t.Errorf("a summary's prompt %q", got)
	}
}

// The result's fallback bound is the serving machines' own read of the
// status.
func TestAccessDoneBoundIsFollowEvery(t *testing.T) {
	if orgid.FollowEvery > 10*time.Minute {
		t.Fatalf("orgid.FollowEvery %v: accessDone says 10 minutes", orgid.FollowEvery)
	}
}

// The access log trails a serving machine by its posts' interval
// (relay orgenrol TestAuditShipsABurstInOnePost); the help names it.
func TestAccessLogLagIsShipEvery(t *testing.T) {
	if orgaudit.ShipEvery != 30*time.Second || !strings.Contains(accessUsage, "at most once every 30 s") {
		t.Fatalf("orgaudit.ShipEvery %v: the help of nfltr access log says 30 s", orgaudit.ShipEvery)
	}
}

// allow for a person no machine of the organisation belongs to asks
// first; no is nothing signed, and with no terminal it refuses.
func TestAccessAllowUnjoinedPersonAsks(t *testing.T) {
	h, relay, _, _ := approveSetup(t)
	var asked []string
	h.env.confirm = func(q string) (bool, error) { asked = append(asked, q); return false, nil }
	if code, _, errs := h.access("allow", "bob@example.com", "web-1/pg"); code != 1 || !strings.Contains(errs, "nothing was signed") {
		t.Fatalf("allow, answered no: %d %s", code, errs)
	}
	if len(asked) != 1 || asked[0] != "No one with the address bob@example.com has joined the organisation yet. Allow them anyway? [y/N] " {
		t.Fatalf("asked %q", asked)
	}
	if relay.policyOf(t).Number != 0 {
		t.Fatal("signed a rule the owner said no to")
	}
	h.env.confirm = nil
	if code, _, errs := h.access("allow", "bob@example.com", "web-1/pg"); code != 1 || !strings.Contains(errs, "no terminal is attached") {
		t.Fatalf("allow, no terminal: %d %s", code, errs)
	}
}

// nfltr access remove all all/* (the rule nfltr org init makes) says it
// cuts every machine's access to every service, with the count of
// machines and the rules left, and the allow commands that let them back;
// it asks once at a terminal, and without one it signs nothing unless
// --yes. A no signs nothing; the removal ends with the next step.
func TestAccessRemoveEveryRuleSaysWhatItCuts(t *testing.T) {
	h, relay, _, _ := approveOnGroups(t, newHarness(t), "web,all") // one machine, web-1
	if code, out, errs := h.access("allow", "all", "all/*"); code != 0 {
		t.Fatalf("allow all all/*: %d %q %s", code, out, errs)
	}
	waitFor(t, "the status carries the rule", func() bool { return relay.policyOf(t).Number == 1 })
	said := func(errs string) bool {
		return strings.Contains(errs, "Removing all all/* cuts every machine's access to every service in the organisation: none of its machines (1 now) reaches a service on another except through the 0 other rules (nfltr access list).") &&
			strings.Contains(errs, "Afterwards: "+allowBack)
	}
	h.env.confirm = nil
	if code, _, errs := h.access("remove", "all", "all/*"); code != 1 || !said(errs) || !strings.Contains(errs, "no terminal is attached to confirm removing all all/*: run it at a terminal, or add --yes (nfltr access remove --yes all all/*); nothing was signed") {
		t.Fatalf("remove without a terminal: %d %s", code, errs)
	}
	h.env.confirm = func(string) (bool, error) {
		return false, errors.New("approve asks on a terminal, and none is attached")
	}
	if code, _, errs := h.access("remove", "all", "all/*"); code != 1 || !strings.Contains(errs, "none is attached: run it at a terminal, or add --yes") {
		t.Fatalf("remove where the terminal cannot be opened: %d %s", code, errs)
	}
	h.env.confirm = func(string) (bool, error) { return false, nil }
	if code, _, errs := h.access("remove", "all", "all/*"); code != 1 || !strings.Contains(errs, "not removed; nothing was signed") {
		t.Fatalf("remove answered no: %d %s", code, errs)
	}
	if p := relay.policyOf(t); p.Number != 1 || len(p.Rules) != 1 {
		t.Fatalf("a refused removal signed rules %+v", p)
	}
	asked := ""
	h.env.confirm = func(q string) (bool, error) { asked = q; return true, nil }
	if code, out, errs := h.access("remove", "all", "all/*"); code != 0 || asked != "Remove it? [y/N] " || out != accessDone+"\nNext: "+allowBack+"\n" || !said(errs) {
		t.Fatalf("remove answered yes: %d %q %q %s", code, asked, out, errs)
	}
	if p := relay.policyOf(t); p.Number != 2 || len(p.Rules) != 0 {
		t.Fatalf("the relay's copy right after remove: %+v", p)
	}
	h.accessOK("allow", "all", "all/*")
	waitFor(t, "the status carries the rule again", func() bool { return relay.policyOf(t).Number == 3 })
	h.env.confirm = nil
	if code, out, errs := h.access("remove", "--yes", "all", "all/*"); code != 0 || !strings.HasPrefix(out, accessDone) || !said(errs) {
		t.Fatalf("remove --yes: %d %q %s", code, out, errs)
	}
}

// access request's synopsis names --for as the option it is, with its
// real default (1h: the least a grant needs, an approver can be asked
// again), not "--for 4h" as if it were required.
func TestAccessRequestHelpNamesTheDefault(t *testing.T) {
	var out, errs strings.Builder
	runAccess([]string{"--help"}, env{stdout: &out, stderr: &errs})
	for _, want := range []string{"request WHERE/SERVICE [--for 1h]", "request INVITE [--for 1h]"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("access help lacks %q", want)
		}
	}
	errs.Reset()
	runAccess([]string{"request", "-h"}, env{stdout: &out, stderr: &errs})
	if !strings.Contains(errs.String(), "(default 1h0m0s)") {
		t.Errorf("access request -h: --for's default is not 1h:\n%s", errs.String())
	}
	errs.Reset()
	if code := runAccess([]string{"request", "crm"}, env{stdout: &out, stderr: &errs}); code != 2 || !strings.Contains(errs.String(), "WHERE/SERVICE [--for 1h]") {
		t.Errorf("access request crm: exit %d %q, want a usage refusal with [--for 1h]", code, errs.String())
	}
}
