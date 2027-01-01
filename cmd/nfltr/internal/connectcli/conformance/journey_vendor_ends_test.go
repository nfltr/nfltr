// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const vendorTarget = "site-1/console"

// vendorVisit is a customer that serves vendorTarget and named its
// approver, and a vendor's engineer in an organisation of its own: nfltr
// runs a command and returns what it printed, ask is the engineer's request
// (its id) of organisation cid for dur.
func vendorVisit(t *testing.T) (j *journey, customer, eng, site *journeyMachine, cid string, nfltr func(*journeyMachine, ...string) string, ask func(*testing.T, string) string) {
	t.Helper()
	j = newJourney(t)
	customer, eng = j.machine("customer", "admin"), j.machine("eng-1", "")
	site = j.machine("site-1", "admin")
	j.login(customer, true)
	j.addMachine(customer, site)
	j.login(eng, true)
	j.serve(site, "console", "harness", "(the customer's service)", "--e2ee")
	out, _ := j.cmd(customer, "", false, "org", "status").CombinedOutput()
	cid = regexp.MustCompile(`o-[a-z0-9]{26}`).FindString(string(out))
	if cid == "" {
		t.Fatalf("no organisation id:\n%s", out)
	}
	if out, err := j.cmd(customer, passphrases(1), true, "access", "invite", vendorTarget).CombinedOutput(); err != nil { // names the approver
		t.Fatalf("access invite: %v\n%s", err, out)
	}
	nfltr = func(m *journeyMachine, args ...string) string {
		out, err := j.cmd(m, "", false, args...).CombinedOutput()
		t.Logf("[%s] nfltr %s: %v\n%s", m.name, strings.Join(args, " "), err, out)
		return string(out)
	}
	ask = func(t *testing.T, dur string) string {
		t.Helper()
		id := requestRe.FindString(nfltr(eng, "access", "request", vendorTarget, "--org", cid, "--for", dur, "--reason", "journey"))
		if id == "" {
			t.Fatal("no request")
		}
		return id
	}
	return j, customer, eng, site, cid, nfltr, ask
}

// TestJourneyVendorEnds are the ends of a vendor's visit as its engineer
// and the customer read them: asked and not answered yet, no grant, the
// grant's end. Each names what happened and the next command.
// The subtests share two organisations and run in order; each stands alone
// with -run 'TestJourneyVendorEnds/<name>'.
func TestJourneyVendorEnds(t *testing.T) {
	t.Parallel()
	const target = vendorTarget
	j, customer, eng, _, cid, nfltr, ask := vendorVisit(t)
	t.Run("asked and not answered", func(t *testing.T) {
		id := ask(t, "10m")
		defer nfltr(customer, "access", "deny", id)
		if out := nfltr(eng, "access", "grants"); !strings.Contains(out, id) {
			t.Errorf("the engineer's access grants do not show the open request %s", id)
		}
		for _, args := range [][]string{{"--org", cid}, nil} { // and the bare name
			if out := j.pipeRefusal(eng, target, args...); !strings.Contains(out, "request "+id+" is waiting on approver") || strings.Contains(out, "nfltr access request") {
				t.Errorf("pipe %v: the refusal does not say request %s waits for an answer, or says to ask again (the third ask is refused):\n%s", args, id, out)
			}
		}
	})
	t.Run("a refusal at a terminal", func(t *testing.T) {
		file := filepath.Join(eng.home, "notes.txt")
		if err := os.WriteFile(file, []byte("notes"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"cp", file, target}, {"perf", target}, {"pipe", target}} {
			out, err := j.cmd(eng, "", true, append(args, "--org", cid)...).CombinedOutput()
			if err == nil || strings.Contains(string(out), `{"event"`) || !strings.Contains(string(out), "nfltr: not_found: ") {
				t.Errorf("nfltr %s: %v; a person at a terminal reads:\n%s\nwant text, nfltr: not_found: ...", args[0], err, out)
			}
		}
	})
	t.Run("the grant ends in a session", func(t *testing.T) {
		id := ask(t, "10s")
		nfltr(customer, "access", "approve", id, "--yes")
		ended := j.holdPipe(eng, target, "--org", cid)()
		if !strings.Contains(ended, "nfltr access request "+target+" --org "+cid) {
			t.Errorf("the session's end at its grant's end names neither the grant nor the next command:\n%s", ended)
		}
		again := regexp.MustCompile(`grant ended \d{4}-\S+Z; run nfltr access request ` + target + ` --org ` + cid)
		if !again.MatchString(ended) || !strings.Contains(ended, "ERROR_REASON_ACCESS_ENDED") || strings.Contains(ended, "session reset") {
			t.Errorf("the session's end does not say when the grant ended, or reads as a network fault:\n%s", ended)
		}
		if out := j.pipeRefusal(eng, target, "--org", cid); !again.MatchString(out) {
			t.Errorf("the refusal after the grant's end does not say it ended:\n%s", out)
		}
		if out := nfltr(eng, "access", "grants"); !again.MatchString(out) {
			t.Errorf("the engineer's access grants do not say the grant ended:\n%s", out)
		}
	})
}

// TestJourneyVendorGivesBack: the engineer takes a request back before it
// is answered and gives a grant back once it is done: neither side has it
// any more, and each is told so. Its own journey: the relay takes a few
// requests a minute of one account.
func TestJourneyVendorGivesBack(t *testing.T) {
	t.Parallel()
	const target = vendorTarget
	j, customer, eng, site, cid, nfltr, ask := vendorVisit(t)
	t.Run("an invite for a service nobody serves", func(t *testing.T) {
		out, err := j.cmd(customer, passphrases(1), true, "access", "invite", "site-1/consle").CombinedOutput()
		if err != nil || !strings.Contains(string(out), "site-1 is online and serves no consle (it serves console)") {
			t.Errorf("a typo in the invite's service is signed without a word (%v):\n%s", err, out)
		}
	})
	t.Run("a second serve on the machine", func(t *testing.T) {
		args := []string{"serve", "clip", "--recv", t.TempDir()}
		out, err := j.cmd(site, "", false, args...).CombinedOutput()
		told := regexp.MustCompile(`add (--agent) (\S+) to run this one beside it`).FindStringSubmatch(string(out))
		if err == nil || told == nil {
			t.Fatalf("the refusal (%v) names no command that runs a --recv beside it:\n%s", err, out)
		}
		startProc(t, "serve site-1/clip", j.cmd(site, "", false, append(args, told[1:]...)...))
		listed, both := "", false
		for range 20 { // under its id alone until the relay has its labels
			listed = nfltr(customer, "services")
			if both = strings.Contains(listed, "site-1/clip") && strings.Contains(listed, "site-1/console"); both {
				break
			}
			time.Sleep(500 * time.Millisecond) //realclock: real-socket smoke (a second serve registers)
		}
		if !both {
			t.Errorf("serve with the advised --agent: the machine's services are not both listed:\n%s", listed)
		}
	})
	t.Run("asked by mistake", func(t *testing.T) {
		id := ask(t, "10m")
		if out, err := j.cmd(eng, "", false, "access", "revoke", id).CombinedOutput(); err != nil {
			nfltr(customer, "access", "deny", id)
			t.Fatalf("the engineer cannot take back request %s: %v\n%s", id, err, out)
		}
		if out := nfltr(customer, "access", "grants"); strings.Contains(out, id) {
			t.Errorf("the customer is still asked to answer request %s, taken back:\n%s", id, out)
		}
		if out := j.pipeRefusal(eng, target, "--org", cid); !strings.Contains(out, "this machine gave request "+id+" back at ") || !strings.Contains(out, "run nfltr access request "+target+" --org "+cid) {
			t.Errorf("the refusal after it names neither the withdrawal nor the next command:\n%s", out)
		}
	})
	t.Run("the engineer gives the access back", func(t *testing.T) {
		id := ask(t, "10m")
		nfltr(customer, "access", "approve", id, "--yes", "--vendor-name", "Acme support")
		if why := j.pipe(eng, target, true, "--org", cid); why != "" {
			t.Fatalf("not reached on the grant: %s", why)
		}
		// The customer's log: the session under the name given to the
		// vendor, and no refusal beside it of what nfltr asked for itself.
		named := regexp.MustCompile(`eng-1.* by grant ` + id + ` by .* for Acme support \(`)
		var log string
		for range 60 { // the serving machine sends its records every few seconds
			if log = nfltr(customer, "access", "log"); named.MatchString(log) {
				break
			}
			time.Sleep(500 * time.Millisecond) //realclock: real-binary smoke (the records reach the issuer)
		}
		if !named.MatchString(log) {
			t.Errorf("the access log does not name the vendor as --vendor-name did:\n%s", log)
		}
		if strings.Contains(log, "nfltr-direct") {
			t.Errorf("the access log has a line of a service nobody serves beside the granted session:\n%s", log)
		}
		held := j.holdPipe(eng, target, "--org", cid)
		out, err := j.cmd(eng, "", false, "access", "revoke", id).CombinedOutput()
		if err != nil || j.pipeOnce(eng, target, "--org", cid) == nil {
			t.Errorf("nfltr access says a grant's holder may revoke it; the engineer's revoke (%v) left the access in force:\n%s", err, out)
		}
		if ended := held(); !strings.Contains(ended, "ERROR_REASON_ACCESS_REVOKED") {
			t.Errorf("a session open on the access given back does not end as revoked:\n%s", ended)
		}
		if out := nfltr(customer, "access", "grants"); strings.Contains(out, id) {
			t.Errorf("the customer's list still has the access given back:\n%s", out)
		}
		if out, err := j.cmd(eng, "", false, "access", "revoke", id).CombinedOutput(); err != nil {
			t.Errorf("run again: %v\n%s", err, out)
		}
	})
}
