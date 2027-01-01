// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
)

var (
	keyLine = regexp.MustCompile(`nfltr-key1\.\S+`)
	keyCode = regexp.MustCompile(`(?m)^  ([A-Z2-7]{4}(?:-[A-Z2-7]{4}){3})$`)
)

// vendorSetup is passSetup, whose rule also lets ana pass web-1/pg to people
// of other organisations, and a vendor on the same relay with eng and fay.
// stop ends the customer's issuer.
func vendorSetup(t *testing.T) (h, ana, eng, fay *harness, vid string, stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	h, relay, issuerDone := grantSetupDone(t, ctx)
	ana = h.joinPerson(t, relay, "ana-mac", "ana@example.com")
	h.accessOK("allow", "ana@example.com", "web-1/pg", "--pass-on", "2", "--outside")
	v := newHarness(t)
	v.setNow(h.clock())
	v.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
	v.ok("init", "--groups", "web", "--recovery-out", filepath.Join(v.tmp, "rec.key"))
	start, began := v.clock(), time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = orgenrol.Service{Mailbox: relay, Dir: v.env.dir, Logger: slog.New(slog.DiscardHandler),
			Now: func() time.Time { return start.Add(time.Since(began)) }, Wait: 20 * time.Millisecond}.Run(t.Context())
	}()
	t.Cleanup(func() { <-done })
	waitFor(t, "the vendor's issuer puts its root and its CRL", func() bool {
		relay.moveRelay.mu.Lock()
		defer relay.moveRelay.mu.Unlock()
		n := map[string]int{}
		for box, envs := range relay.boxes {
			if len(envs) > 0 {
				n[box[strings.LastIndex(box, ".")+1:]]++
			}
		}
		return n["root"] == 2 && n["crl"] == 2
	})
	eng, fay = v.joinPerson(t, relay, "eng-1", "eng@vendor.example"), v.joinPerson(t, relay, "fay-1", "fay@vendor.example")
	id, err := orgid.Load(memberDir(eng.env))
	if err != nil {
		t.Fatal(err)
	}
	return h, ana, eng, fay, id.OrgID(), func() { cancel(); <-issuerDone }
}

// What the three type and read:
// eng prints a key, ana compares its code by phone and passes web-1/pg to it,
// eng takes the line and passes it to fay. Each name of the other
// organisation is said to be its own word. Eng's end of fay's reaches ana's
// issuer, and ana's ends both.
func TestAccessPassedToAVendor(t *testing.T) {
	t.Parallel()
	h, ana, eng, fay, vid, _ := vendorSetup(t)
	cust, err := orgid.Load(memberDir(ana.env))
	if err != nil {
		t.Fatal(err)
	}
	cid := cust.OrgID()
	out := eng.accessOK("key")
	line, code := keyLine.FindString(out), keyCode.FindStringSubmatch(out)
	if code == nil || !strings.Contains(out, "this machine's key is of eng@vendor.example, organisation ") || !strings.Contains(out, "("+vid+"). For them that is only your word, so they ask you by phone for this code:") {
		t.Fatalf("key: %q", out)
	}
	asked := ""
	ana.env.confirm = func(q string) (bool, error) { asked = q; return true, nil }
	c, out, errs := ana.access("pass", "web-1/pg", line[:70], line[70:], "--for", "4h", "--more", "1") // a mail program broke the line
	pass, id := passLine.FindStringSubmatch(out), passName.FindStringSubmatch(out)
	who := `"eng@vendor.example" of organisation ` + vid
	if c != 0 || pass == nil || id == nil || asked != "Did they read you the same code? [y/N] " ||
		!strings.Contains(errs, "This key says it is of "+who+", which calls itself ") || !strings.Contains(errs, "Both names are their own word.\nCall them on a number you know.") || !strings.Contains(errs, code[1]) ||
		!strings.HasPrefix(out, who+" may use web-1/pg until ") || !strings.Contains(out, "They may pass it on once, to a colleague of their organisation. The audit records every session.\n") {
		t.Fatalf("pass: %d %q %s", c, out, errs)
	}
	if out := ana.accessOK(); !strings.Contains(out, "you gave "+id[1]+": "+who+" may use web-1/pg and pass it on once until ") {
		t.Errorf("ana's list: %q", out)
	}
	if out := ana.accessOK("grants"); !strings.Contains(out, "pass "+id[1]+": organisation "+vid+", which this machine has no name for (claims: \"person:eng@vendor.example\") may use machine:web-1/pg until ") || !strings.Contains(out, "passed on by ana@example.com; an admin ends it: nfltr access revoke "+id[1]) || strings.Contains(out, "grant :") {
		t.Errorf("ana's grants: %q", out)
	}

	fay.refuses(1, "this pass works on eng-1 only", "take", pass[1])
	if id, err := orgid.Load(memberDir(fay.env)); err != nil {
		t.Fatal(err)
	} else if _, held := id.Partners().Held(cid); held {
		t.Error("a line for another machine made fay's keep the organisation it names")
	}
	out = eng.accessOK("take", pass[1])
	if !strings.HasPrefix(out, "\"ana@example.com\" of organisation "+cid+" lets you use web-1/pg until ") || !strings.Contains(out, "The name is their own word.\nTry it: nfltr pipe --org "+cid+" web-1/pg\n") ||
		!strings.Contains(out, "You may pass it on once, to a colleague of your organisation: nfltr access pass --org "+cid+" web-1/pg MACHINE\n") {
		t.Fatalf("take: %q", out)
	}
	if again := eng.accessOK("take", pass[1]); again != out {
		t.Errorf("take again: %q", again)
	}
	if out := eng.accessOK(); !strings.Contains(out, "you took "+id[1]+": \"ana@example.com\" of organisation "+cid+" lets you use web-1/pg of organisation "+cid+" and pass it on once until ") {
		t.Errorf("eng's list: %q", out)
	}

	eng.refuses(1, "\"ana@example.com\" of organisation "+cid+" passed you access to its web-1/pg, and a name without --org is only ever your own organisation's: nfltr access pass --org "+cid+" web-1/pg MACHINE", "pass", "web-1/pg", "fay-1")
	eng.refuses(1, "is a pass, which nobody approves or denies", "approve", id[1])
	eng.refuses(1, id[1]+" was given to this machine by \"ana@example.com\" of organisation "+cid+": ask", "revoke", id[1])
	eng.refuses(1, "open it with nfltr forward web-1/pg", "pass", "--org", cid, "web-1/pg", "--", "true")
	eng.refuses(2, "--code is of another organisation's key, and a command has none", "pass", "--code", code[1], "web-1/pg", "--", "true")
	eng.refuses(1, "goes to your own colleagues only", "pass", "--org", cid, "web-1/pg", keyLine.FindString(fay.accessOK("key")))
	out = eng.accessOK("pass", "--org", cid, "web-1/pg", "fay-1")
	on, onID := passLine.FindStringSubmatch(out), passName.FindStringSubmatch(out)
	if on == nil || onID == nil || !strings.HasPrefix(out, "fay-1 may use web-1/pg of organisation "+cid+" until ") {
		t.Fatalf("eng's pass: %q", out)
	}
	if out := fay.accessOK("take", on[1]); !strings.HasPrefix(out, "eng@vendor.example of your organisation lets you use web-1/pg of organisation "+cid+" until ") || strings.Contains(out, "their own word") || strings.Contains(out, "You may pass it on") {
		t.Errorf("fay's take: %q", out)
	}

	out = eng.accessOK("revoke", onID[1][:7])
	if !strings.HasPrefix(out, onID[1]+" is ended: organisation "+cid+"'s issuer lists it, and web-1 ends fay@vendor.example's sessions on it when it reads that list") {
		t.Fatalf("eng's revoke: %q", out)
	}
	if out := eng.accessOK(); strings.Contains(out, onID[1]) {
		t.Errorf("eng's list after it: %q", out)
	}
	waitFor(t, "fay reads that it was ended", func() bool {
		_, _, errs := fay.access("take", on[1])
		return strings.Contains(errs, "this pass was ended before its time. Ask eng@vendor.example for another")
	})
	if out := ana.accessOK("revoke", id[1]); !strings.HasPrefix(out, id[1]+" is ended: "+who+" may no longer use web-1/pg on it, nor anybody it was passed on to.") {
		t.Errorf("ana's revoke: %q", out)
	}
	waitFor(t, "eng reads that it was ended", func() bool {
		_, _, errs := eng.access("take", pass[1])
		return strings.Contains(errs, "this pass was ended before its time. Ask \"ana@example.com\" of organisation "+cid+" for another")
	})
	waitFor(t, "the status lists it no more", func() bool { return !strings.Contains(ana.accessOK("grants"), "pass "+id[1]) })
	if out := h.accessOK("list"); !strings.Contains(out, "person:ana@example.com may use machine:web-1/pg and pass it on, up to 2 times in a row, to people of other organisations too\n") {
		t.Errorf("list: %q", out)
	}
}

// Nothing is signed for a key whose code nobody compared, one the rules let
// nobody have, or while no issuer can list it; each says what to do.
func TestAccessPassToAVendorRefusals(t *testing.T) {
	t.Parallel()
	h, ana, eng, _, _, stop := vendorSetup(t)
	out := eng.accessOK("key")
	line, code := keyLine.FindString(out), keyCode.FindStringSubmatch(out)[1]
	pass := func(more ...string) []string { return append([]string{"pass", "web-1/pg", line}, more...) }

	ana.env.confirm = nil
	ana.refuses(1, "give the one they read to you with --code; nothing was passed on", pass()...)
	ana.env.confirm = func(string) (bool, error) { return false, errors.New("closed") }
	ana.refuses(1, "give the one they read to you with --code; nothing was passed on", pass()...)
	ana.env.confirm = func(string) (bool, error) { return false, nil }
	ana.refuses(1, "nothing was passed on: ask them for the line again", pass()...)
	ana.env.confirm = func(string) (bool, error) { t.Error("asked, though it is refused anyway"); return false, nil }
	ana.refuses(1, "somebody may have changed the line on its way. Nothing was passed on", pass("--code", "AAAA-BBBB-CCCC-DDDD")...)
	ana.refuses(1, "the latest you can give", pass("--for", "200h")...)
	ana.refuses(1, "that is not a whole key", "pass", "web-1/pg", line[:len(line)-4])
	ana.refuses(1, "of your own organisation: name the machine", "pass", "web-1/pg", keyLine.FindString(ana.accessOK("key")))
	ana.refuses(2, "--code is of another organisation's key", "pass", "web-1/pg", "eng-1", "--code", code)
	ana.refuses(1, "You may not pass web-1/crm on to another organisation", func() []string {
		h.accessOK("allow", "ana@example.com", "web-1/crm")
		return []string{"pass", "web-1/crm", line}
	}()...)
	h.accessOK("allow", "ana@example.com", "web-1/pg", "--outside=false")
	ana.refuses(1, "You may not pass web-1/pg on to another organisation. The owner can change that: nfltr access allow WHO web-1/pg --pass-on N --outside", pass()...)
	h.accessOK("allow", "ana@example.com", "web-1/pg", "--outside")
	if out := ana.accessOK("grants"); strings.Contains(out, "you gave") || strings.Contains(out, "pass p-") {
		t.Errorf("a refused pass was kept or listed: %q", out)
	}
	stop()
	// Nobody knows whether the issuer reads it yet: ana can end it.
	ana.refuses(1, "It may still list this one, p-", pass("--wait", "1s", "--code", strings.ToLower(strings.ReplaceAll(code, "-", " ")))...)
	given := regexp.MustCompile(`you gave (p-[0-9a-f]+): "eng@vendor.example" of organisation o-[a-z0-9]{26} may use web-1/pg`).FindStringSubmatch(ana.accessOK("grants"))
	if given == nil {
		t.Fatalf("the pass that nobody answered for is not hers to end: %q", ana.accessOK("grants"))
	}
	ana.refuses(1, "its list, which a machine reads when this message does not reach it, lacks it", "revoke", given[1], "--wait", "1s")
	if out := ana.accessOK("grants"); !strings.Contains(out, "may use web-1/pg no more: it was ended") {
		t.Errorf("ended, and still among what she gives: %q", out)
	}
}

// --outside is the root's word beside --pass-on, kept by a change that does
// not name it, and gone with the passing on.
func TestAccessAllowOutside(t *testing.T) {
	t.Parallel()
	h, _, _, relay := passSetup(t)
	rule := func(pass int, outside bool) {
		t.Helper()
		p := relay.policyOf(t)
		r := orgid.Rule{Who: "person:ana@example.com", Where: "machine:web-1", Service: "pg", Pass: pass, Outside: outside}
		if len(p.Rules) != 1 || p.Rules[0] != r {
			t.Fatalf("rules %+v, want %+v alone", p.Rules, r)
		}
	}
	allow := func(more ...string) string {
		return h.accessOK(append([]string{"allow", "ana@example.com", "web-1/pg"}, more...)...)
	}
	allow("--outside")
	rule(1, true)
	if out := allow(); !strings.Contains(out, "and pass it on once, to people of other organisations too already: nothing was signed") {
		t.Errorf("allow again: %q", out)
	}
	allow("--pass-on", "2")
	rule(2, true)
	allow("--outside=false")
	rule(2, false)
	allow("--outside", "--pass-on", "3")
	rule(3, true)
	allow("--pass-on", "0")
	rule(0, false)
	h.refuses(2, "say how many times too, --pass-on 1 or more", "allow", "ana@example.com", "web-1/pg", "--outside")
	h.refuses(2, "say how many times too, --pass-on 1 or more", "allow", "ana@example.com", "web-1/pg", "--outside", "--pass-on", "0")
	h.accessOK("allow", "ana@example.com", "web-1/pg", "--pass-on", "1", "--outside")
	h.accessOK("remove", "ana@example.com", "web-1/pg")
	if p := relay.policyOf(t); len(p.Rules) != 0 {
		t.Fatalf("after remove: %+v", p.Rules)
	}
	if got, want := accessQuestion(true, orgid.Rule{Who: "person:ana", Where: "machine:web-1", Service: "pg", Pass: 1, Outside: true}), "Allow ana to use web-1/pg and pass it on once, to people of other organisations too?"; got != want {
		t.Errorf("the root's question: %q, want %q", got, want)
	}
}

// The rule is taken back while ana is on the phone: her machine does not know
// it yet, her issuer does, and what it refused she did not give.
func TestAPassTheIssuerRefusesIsNotKept(t *testing.T) {
	t.Parallel()
	h, ana, eng, _, _, _ := vendorSetup(t)
	line := keyLine.FindString(eng.accessOK("key"))
	ana.env.confirm = func(string) (bool, error) {
		h.accessOK("allow", "ana@example.com", "web-1/pg", "--outside=false")
		return true, nil
	}
	ana.refuses(1, "no rule lets its giver pass web-1/pg on to another organisation's machine", "pass", "web-1/pg", line)
	if out := ana.accessOK("grants"); strings.Contains(out, "p-") {
		t.Errorf("a pass that the issuer refused was kept: %q", out)
	}
}
