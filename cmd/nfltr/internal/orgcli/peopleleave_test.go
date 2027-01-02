// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// leaver is ana, a member with the machine env ana holds, and forgot, how
// often a leave removed this machine's files.
func leaver(t *testing.T) (h *harness, ana env, forgot *int) {
	t.Helper()
	h, _ = peopleSetup(t, "ana@example.com")
	_, invite, _ := h.people("invite", "ana@example.com")
	ana = h.device(t)
	if code, out, errs := join(ana, invite, "--invite-file", "-"); code != 0 {
		t.Fatalf("ana joins: %d %q %s", code, out, errs)
	}
	forgot = new(int)
	ana.forget = func(_, _ io.Writer) int { *forgot++; return 0 }
	ana.confirm = func(string) (bool, error) { return true, nil }
	return h, ana, forgot
}

// addMachine is a machine name of e's person, by a code e's machine makes.
func (h *harness) addMachine(t *testing.T, e env, name string) {
	t.Helper()
	bundle, _, ok, err := mintScoped(e, CodeAsk{Name: name}, h.clock())
	if err != nil || !ok {
		t.Fatalf("a code for %s: ok %v, %v", name, ok, err)
	}
	_, _, tok, err := ParseJoinBundle([]byte(bundle))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := redeemCodeAt(h, h.env.dir, tok, name); err != nil {
		t.Fatalf("%s joins: %v", name, err)
	}
}

// published waits until the issuer published name, a machine of e's person.
func published(t *testing.T, e env, name string) {
	t.Helper()
	waitFor(t, "the member log on the relay holds "+name, func() bool {
		m, err := orgmachine.Open(filepath.Join(e.dir, "machine"))
		if err != nil {
			t.Fatal(err)
		}
		o, err := linkOf(e, m)
		return err == nil && slices.Contains(machineNames(o.others("ana@example.com")), name)
	})
}

func machinesIn(st *orglog.State, person string) int { return len(personsMachines(st, person)) }

// nfltr people leave removes each machine of the person's from the member
// log, the one it runs on last (Leave.tla DoneMeansGone), one that joined
// while it asked too (mutant resign-blind). Run again on a machine that is
// out, it finishes what is left here (LeaveFinishes).
func TestPeopleLeave(t *testing.T) {
	t.Parallel()
	h, ana, forgot := leaver(t)
	h.addMachine(t, ana, "ana-box")
	published(t, ana, "ana-box")
	ana.confirm = func(q string) (bool, error) {
		if !strings.Contains(q, "ana-box and this one") {
			t.Errorf("the question does not name the machines: %q", q)
		}
		h.addMachine(t, ana, "ana-late")
		return true, nil
	}
	code, out, errs := peopleOn(ana, "leave")
	if code != 0 || !strings.Contains(out, "ana-box is out") || !strings.Contains(out, "ana-late is out") || !strings.Contains(out, "You left organisation") || !strings.Contains(out, "nfltr people invite ana@example.com") {
		t.Fatalf("leave: %d %q %s", code, out, errs)
	}
	if n := machinesIn(h.memberState(t), "ana@example.com"); n != 0 || *forgot != 1 {
		t.Fatalf("after leave: %d machines in the log, forgot %d times", n, *forgot)
	}
	if code, out, errs := peopleOn(ana, "leave"); code != 0 || !strings.Contains(out, "is out of organisation") || *forgot != 2 {
		t.Fatalf("leave again: %d %q %s, forgot %d times", code, out, errs, *forgot)
	}
	if _, out, _ := h.people("list"); !strings.Contains(out, "ana@example.com                left on "+h.clock().UTC().Format(time.DateOnly)+"\n") {
		t.Fatalf("the owner's list after it: %q", out)
	}
	if _, out, _ := h.people("list", "--json"); !strings.Contains(out, `"left_at":"`) || strings.Contains(out, `"removed`) {
		t.Fatalf("the owner's list for programs: %q", out)
	}
	if code, _, errs := h.people("invite", "ana@example.com"); code != 0 {
		t.Fatalf("an invite brings ana back: %s", errs)
	}
}

// Each refusal of a leave comes before anything is removed and names what to
// run.
func TestPeopleLeaveRefusals(t *testing.T) {
	t.Parallel()
	refused := func(t *testing.T, h *harness, e env, want ...string) {
		t.Helper()
		before := machinesIn(h.memberState(t), "ana@example.com")
		code, out, errs := peopleOn(e, "leave")
		if code != 1 {
			t.Fatalf("leave: exit %d %q", code, out)
		}
		for _, w := range want {
			if !strings.Contains(errs, w) {
				t.Errorf("the refusal does not say %q: %s", w, errs)
			}
		}
		if n := machinesIn(h.memberState(t), "ana@example.com"); n != before {
			t.Errorf("a refused leave removed a machine: %d of %d left", n, before)
		}
	}
	t.Run("not confirmed", func(t *testing.T) {
		t.Parallel()
		h, ana, _ := leaver(t)
		ana.confirm = func(string) (bool, error) { return false, nil }
		refused(t, h, ana, "nothing was changed")
		ana.confirm = nil
		refused(t, h, ana, "--yes", "nothing was changed")
	})
	t.Run("the issuer's machine", func(t *testing.T) {
		t.Parallel()
		h, _, _ := leaver(t)
		refused(t, h, h.env, "nfltr org move receive", "nothing was changed")
	})
	t.Run("an admin", func(t *testing.T) {
		t.Parallel()
		h, ana, _ := leaver(t)
		if code, _, errs := h.people("set", "ana@example.com", "admin"); code != 0 {
			t.Fatal(errs)
		}
		refused(t, h, ana, "nfltr people set ana@example.com member", "nothing was changed")
	})
	codeFor := func(t *testing.T, h *harness) {
		t.Helper()
		s, err := orgissuer.Lock(h.env.dir)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Unlock()
		iss, err := s.Open()
		if err == nil {
			_, err = h.rootCode(iss, "ana-new", "ana@example.com", []string{"web"})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Run("a code somebody else made", func(t *testing.T) {
		t.Parallel()
		h, ana, _ := leaver(t)
		codeFor(t, h)
		waitFor(t, "the member log on the relay holds the code", func() bool {
			m, err := orgmachine.Open(filepath.Join(ana.dir, "machine"))
			if err != nil {
				t.Fatal(err)
			}
			o, err := linkOf(ana, m)
			return err == nil && slices.ContainsFunc(o.l.State().Codes(), func(c orglog.CodeInfo) bool { return c.Person == "ana@example.com" && c.Left() > 0 })
		})
		refused(t, h, ana, "a code somebody else made", "nfltr people remove ana@example.com", "nothing was changed")
	})
	// After the first look at the log: the head the last removal is signed on
	// has it (Leave.tla, mutant owner-code-unseen).
	t.Run("a code somebody else makes meanwhile", func(t *testing.T) {
		t.Parallel()
		h, ana, _ := leaver(t)
		ana.confirm = func(string) (bool, error) { codeFor(t, h); return true, nil }
		refused(t, h, ana, "a code somebody else made", "nfltr people remove ana@example.com", "this machine is not out yet")
	})
	t.Run("no organisation", func(t *testing.T) {
		t.Parallel()
		h, _, _ := leaver(t)
		refused(t, h, h.device(t), "in no organisation")
	})
}

// On a member's machine nfltr people list shows the issuer's roster and
// nfltr access list what this machine may use; what only the owner's machine
// does names it, and never nfltr org init.
func TestMembersViews(t *testing.T) {
	t.Parallel()
	h, ana, _ := leaver(t)
	if code, out, errs := peopleOn(ana, "list"); code != 0 || !strings.Contains(out, "ana@example.com") || !strings.Contains(out, "member") {
		t.Fatalf("people list on a member's machine: %d %q %s", code, out, errs)
	}
	for _, args := range [][]string{{"invite", "x@example.com"}, {"set", "ana@example.com", "admin"}, {"limit", "3"}} {
		if code, _, errs := peopleOn(ana, args...); code != 1 || !strings.Contains(errs, "only its owner's machine") || strings.Contains(errs, "org init") {
			t.Errorf("people %s on a member's machine: %d %s", args[0], code, errs)
		}
	}
	list := func() string {
		t.Helper()
		h := &harness{t: t, env: ana}
		return h.accessOK("list")
	}
	if out := list(); !strings.Contains(out, "no rule lets") || !strings.Contains(out, "nfltr access allow ana@example.com") {
		t.Fatalf("access list with no rule: %q", out)
	}
	h.env.confirm = func(string) (bool, error) { return true, nil }
	h.accessOK("allow", "ana@example.com", "web/pg")
	h.accessOK("allow", "somebody@example.com", "web/secret")
	if out := list(); !strings.Contains(out, "may use:\n  pg on every machine of group web") || strings.Contains(out, "secret") {
		t.Fatalf("access list with one rule of two for ana: %q", out)
	}
}

// A member's machine shows who left and who was removed, each with the day, as
// the owner's does.
func TestMemberSeesWhoLeft(t *testing.T) {
	t.Parallel()
	h, idp := peopleSetup(t, "ana@example.com")
	on := map[string]env{}
	for _, who := range []string{"ana@example.com", "bob@example.com", "cy@example.com"} {
		idp.Email = who
		_, invite, errs := h.people("invite", who)
		d := h.device(t)
		if code, out, more := join(d, invite, "--invite-file", "-"); code != 0 {
			t.Fatalf("%s joins: %d %q %s %s", who, code, out, more, errs)
		}
		d.forget = func(_, _ io.Writer) int { return 0 }
		d.confirm = func(string) (bool, error) { return true, nil }
		on[who] = d
	}
	if code, _, errs := peopleOn(on["bob@example.com"], "leave"); code != 0 {
		t.Fatal(errs)
	}
	if code, _, errs := h.people("remove", "cy@example.com"); code != 0 {
		t.Fatal(errs)
	}
	day := h.clock().UTC().Format(time.DateOnly)
	left, removed := fmt.Sprintf("%-30s left on %s\n", "bob@example.com", day), fmt.Sprintf("%-30s removed on %s\n", "cy@example.com", day)
	var out string
	for name, list := range map[string]func() (int, string, string){
		"the owner's":  func() (int, string, string) { return h.people("list") },
		"the member's": func() (int, string, string) { return peopleOn(on["ana@example.com"], "list") },
	} {
		waitFor(t, name+" list says who left and who was removed", func() bool {
			_, out, _ = list()
			return strings.Contains(out, left) && strings.Contains(out, removed)
		})
	}
}

// The machine that alone holds the root and the issuer says so once somebody
// else is in or invited, with the command that prepares for its loss, and an
// admin's invite names the command that finishes it.
func TestAloneReminder(t *testing.T) {
	t.Parallel()
	h, _ := fileHarness(t)
	h, _, _, _ = approveOn(t, h)
	h.ok("sso", "add", "--id", "idp", "--issuer", "https://idp.example.com", "--client-id", "nfltr-cli", "--groups", "web")
	if l := AloneReminder(h.env.dir, h.clock()); l != "" {
		t.Fatalf("an organisation of one: %q", l)
	}
	_, _, errs := h.people("invite", "ana@example.com", "--admin")
	for _, w := range []string{"nfltr people set ana@example.com admin", "run nfltr org move receive (it prints"} {
		if !strings.Contains(errs, w) {
			t.Errorf("an admin's invite does not say %q: %s", w, errs)
		}
	}
	if _, _, errs := h.run("", "status"); !strings.Contains(errs, "If you lose it, everybody loses the organisation") {
		t.Errorf("org status does not say it: %s", errs)
	}
}
