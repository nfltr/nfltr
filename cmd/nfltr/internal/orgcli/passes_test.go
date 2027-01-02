// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
)

var passLine = regexp.MustCompile(`nfltr access take (nfltr-pass1\.\S+)`)
var passName = regexp.MustCompile(`nfltr access revoke (p-[0-9a-f]+)`)

// passSetup is an organisation with the serving machine web-1, ana's and
// ben's machines, and a rule that lets ana use web-1/pg and pass it on once.
func passSetup(t *testing.T) (h, ana, ben *harness, relay *approveRelay) {
	t.Helper()
	h, relay = grantSetup(t)
	ana = h.joinPerson(t, relay, "ana-mac", "ana@example.com")
	ben = h.joinPerson(t, relay, "ben-laptop", "ben@example.com")
	h.accessOK("allow", "ana@example.com", "web-1/pg", "--pass-on", "1")
	return h, ana, ben, relay
}

func (h *harness) refuses(code int, want string, args ...string) {
	h.t.Helper()
	if got, out, errs := h.access(args...); got != code || !strings.Contains(errs, want) {
		h.t.Errorf("nfltr access %s: exit %d, want %d; stdout %q, stderr %q, want %q", strings.Join(args, " "), got, code, out, errs, want)
	}
}

// What ana and ben type and read: she hands on what a rule lets her, he takes the line on his
// machine and nowhere else, both see it listed with how it ends, and her
// revoke is in her mailbox and at the issuer.
func TestAccessPassedToAColleague(t *testing.T) {
	t.Parallel()
	h, ana, ben, relay := passSetup(t)
	now := ana.clock()
	if code, out, _ := ana.access(); code != 0 || !strings.HasPrefix(out, "Usage: nfltr access") {
		t.Fatalf("nfltr access with no passes: %d %q", code, out)
	}
	until := now.Add(26 * time.Hour).Local().Truncate(time.Minute)
	out := ana.accessOK("pass", "web-1/pg", "ben-laptop", "--until", until.Format("2006-01-02 15:04"))
	line, id := passLine.FindStringSubmatch(out), passName.FindStringSubmatch(out)
	when := until.Format("Mon 2 Jan 15:04")
	if line == nil || id == nil || !strings.HasPrefix(out, "ben-laptop may use web-1/pg until "+when+". It cannot pass it on.\nSend ben@example.com this line; it works on ben-laptop only") {
		t.Fatalf("pass: %q", out)
	}
	ana.refuses(1, "this pass works on ben-laptop only", "take", line[1])
	ben.refuses(1, "that is not a whole pass", "take", line[1][:len(line[1])-9])
	// A mail program broke the line.
	out = ben.accessOK("take", line[1][:70], line[1][70:])
	if out != "ana@example.com lets you use web-1/pg until "+when+".\nTry it: nfltr pipe web-1/pg\n" {
		t.Fatalf("take: %q", out)
	}
	if got := ben.accessOK("take", line[1]); got != out {
		t.Fatalf("take again: %q", got)
	}
	ben.refuses(1, "it goes no further. Ask ana@example.com for a pass with --more 1", "pass", "web-1/pg", "ana-mac")

	if out, want := ana.accessOK(), "you gave "+id[1]+": ben@example.com may use web-1/pg until "+when+"; end it: nfltr access revoke "+id[1]+"\n"; !strings.HasPrefix(out, want) {
		t.Errorf("ana's list: %q, want %q", out, want)
	}
	if out, want := ben.accessOK(), "you took "+id[1]+": ana@example.com lets you use web-1/pg until "+when+"; ana@example.com can end it before\n"; !strings.HasPrefix(out, want) {
		t.Errorf("ben's list: %q, want %q", out, want)
	}
	if out := ben.accessOK("grants"); !strings.Contains(out, "you took "+id[1]) || strings.Contains(out, "no open requests") {
		t.Errorf("ben's grants: %q", out)
	}
	var js struct {
		Given []orgid.Pass `json:"passes_given"`
	}
	if err := json.Unmarshal([]byte(ana.accessOK("grants", "--json")), &js); err != nil || len(js.Given) != 1 || js.Given[0].ID != id[1] {
		t.Errorf("ana's grants --json: %+v %v", js, err)
	}

	ben.refuses(1, id[1]+" was given to this machine by ana@example.com: ask ana@example.com to end it", "revoke", id[1])
	ana.refuses(1, "this machine gave no pass that starts with p-zz", "revoke", "p-zz")
	out = ana.accessOK("revoke", id[1][:6])
	if !strings.HasPrefix(out, id[1]+" is ended: ben@example.com may no longer use web-1/pg on it, nor anybody it was passed on to.") {
		t.Fatalf("revoke: %q", out)
	}
	if got := mailedRevokes(t, relay, ana); got != id[1] {
		t.Errorf("ana's revoke mailbox holds the revokes of %q, want %s", got, id[1])
	}
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	log, err := s.Lines()
	s.Unlock()
	if n := bytes.Count(bytes.Join(log, nil), []byte(id[1])); err != nil || n != 1 {
		t.Errorf("the issuer's log names the revoked pass %d times, want once", n)
	}
	if out := ana.accessOK(); !strings.Contains(out, "may use web-1/pg no more: it was ended") {
		t.Errorf("ana's list after the revoke: %q", out)
	}
	if out := ana.accessOK("revoke", id[1]); !strings.HasPrefix(out, id[1]+" is ended") {
		t.Errorf("revoke again: %q", out)
	}

	// Named by his address, it is for his one machine.
	if out := ana.accessOK("pass", "web-1/pg", "ben@example.com"); !strings.HasPrefix(out, "ben-laptop may use web-1/pg until ") || !strings.Contains(out, "it works on ben-laptop only") {
		t.Errorf("a pass to a person's address: %q", out)
	}
	// Another person's: an admin alone, by its whole name.
	ben.refuses(1, "an admin ends another person's by its whole name", "revoke", "p-01234567")
	ben.refuses(1, "this machine did not give p-0123456789abcdef, so only an admin or the owner can end it from here", "revoke", "p-0123456789abcdef")
}

// Whoever may not pass access on, or gives a time that is none, reads what
// to do next.
func TestAccessPassRefusals(t *testing.T) {
	t.Parallel()
	h, ana, ben, _ := passSetup(t)
	h.accessOK("allow", "ana@example.com", "web-1/crm")
	ana.refuses(1, "Your access to web-1/crm is for you only. The owner can change that: nfltr access allow ana@example.com 'web-1/crm' --pass-on 1", "pass", "web-1/crm", "ben-laptop")
	ben.refuses(1, "You have no access to web-1/pg by a rule", "pass", "web-1/pg", "ana-mac")
	ana.refuses(1, `"carol" is no machine of your organisation. Its machines: ana-mac (ana@example.com), ben-laptop (ben@example.com)`, "pass", "web-1/pg", "carol")
	ana.refuses(1, "you may pass web-1/pg on, but not let others pass it on again: leave --more out", "pass", "web-1/pg", "ben-laptop", "--more", "1")
	ana.refuses(1, "the latest you can give web-1/pg until", "pass", "web-1/pg", "ben-laptop", "--for", "200h")
	ana.refuses(2, "usage: nfltr access pass", "pass", "web-1/pg")
	ana.refuses(2, "usage: nfltr access pass", "pass", "web-1/pg", "--")
	ana.refuses(2, "usage: nfltr access take", "take")
	ana.refuses(2, "one of them", "pass", "web-1/pg", "ben-laptop", "--for", "1h", "--until", "fri")
	ana.refuses(2, `--until "someday": want a time (18:00)`, "pass", "web-1/pg", "ben-laptop", "--until", "someday")
	ana.refuses(2, "--name is a command's", "pass", "web-1/pg", "ben-laptop", "--name", "x")
	ana.refuses(2, "executable file not found", "pass", "web-1/pg", "--", "no-such-command-here")
	h.refuses(2, "access may be passed on 0 to 3 times", "allow", "ana@example.com", "web-1/pg", "--pass-on", "4")
	if out := ana.accessOK("grants"); !strings.Contains(out, "no open requests") {
		t.Errorf("a refused pass was kept: %q", out)
	}
}

// nfltr access allow --pass-on changes the one rule there is, and without
// it leaves the rule its number.
func TestAccessAllowPassOn(t *testing.T) {
	t.Parallel()
	h, _, _, relay := passSetup(t)
	rule := func(want int) {
		t.Helper()
		p := relay.policyOf(t)
		r := orgid.Rule{Who: "person:ana@example.com", Where: "machine:web-1", Service: "pg", Pass: want}
		if len(p.Rules) != 1 || p.Rules[0] != r {
			t.Fatalf("rules %+v, want %+v alone", p.Rules, r)
		}
	}
	rule(1)
	if out := h.accessOK("list"); !strings.Contains(out, "person:ana@example.com may use machine:web-1/pg and pass it on once\n") {
		t.Errorf("list: %q", out)
	}
	if out := h.accessOK("allow", "ana@example.com", "web-1/pg"); !strings.Contains(out, "and pass it on once already: nothing was signed (--pass-on 0 ends the passing on)") {
		t.Errorf("allow without --pass-on: %q", out)
	}
	h.accessOK("allow", "ana@example.com", "web-1/pg", "--pass-on", "3")
	rule(3)
	h.accessOK("allow", "--pass-on", "0", "ana@example.com", "web-1/pg")
	rule(0)
	h.accessOK("allow", "ana@example.com", "web-1/pg", "--pass-on", "2")
	h.accessOK("remove", "ana@example.com", "web-1/pg")
	if p := relay.policyOf(t); len(p.Rules) != 0 {
		t.Fatalf("after remove: %+v", p.Rules)
	}
	for n, want := range map[int]string{0: "Allow ana to use web-1/pg?", 1: "Allow ana to use web-1/pg and pass it on once?", 3: "Allow ana to use web-1/pg and pass it on, up to 3 times in a row?"} {
		if got := accessQuestion(true, orgid.Rule{Who: "person:ana", Where: "machine:web-1", Service: "pg", Pass: n}); got != want {
			t.Errorf("the root's question: %q, want %q", got, want)
		}
	}
}

// A command has the service at a port of this machine while it runs, on a
// pass and a key of its own; neither is in its environment; its exit is
// nfltr's; and the pass ends with it.
func TestAccessPassedToACommand(t *testing.T) {
	//serial: it stands in for connectcli.Lend
	_, ana, _, relay := passSetup(t)
	var given *orgid.Identity
	closed := false
	old := lend
	t.Cleanup(func() { lend = old })
	lend = func(target string, as *orgid.Identity, _ io.Writer) (string, func(), error) {
		if target != "web-1/pg" {
			t.Errorf("lent %s", target)
		}
		given = as
		return "127.0.0.1:41234", func() { closed = true }, nil
	}
	script := filepath.Join(t.TempDir(), "My Report")
	envFile := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf '%s|%s' \"$NFLTR_WEB_1_PG\" \"$1\"\nenv >'"+envFile+"'\nexit 7\n"), 0o700); err != nil { // #nosec G306 -- a script to run
		t.Fatal(err)
	}
	code, out, errs := ana.access("pass", "web-1/pg", "--", script, "--until")
	if code != 7 || out != "127.0.0.1:41234|--until" || !closed {
		t.Fatalf("exit %d, stdout %q, port closed %v, stderr %q", code, out, closed, errs)
	}
	if !regexp.MustCompile(`^my-report may use web-1/pg at \$NFLTR_WEB_1_PG until .*\d\d:\d\d or until it ends\.\n$`).MatchString(errs) {
		t.Errorf("stderr %q", errs)
	}
	cert, err := given.Certificate()
	if err != nil || cert.Leaf.Subject.CommonName != "key:my-report" {
		t.Fatalf("the identity it was lent: %v %v", cert.Leaf.Subject, err)
	}
	if env, err := os.ReadFile(envFile); err != nil || strings.Contains(string(env), "PRIVATE KEY") || strings.Contains(string(env), "nfltr-pass1") {
		t.Errorf("the command's environment holds a key or a pass (%v)", err)
	}
	list := ana.accessOK()
	id := regexp.MustCompile(`you gave (p-\S+): the command my-report may use web-1/pg no more: it was ended`).FindStringSubmatch(list)
	if id == nil {
		t.Fatalf("list after the run: %q", list)
	}
	if got := mailedRevokes(t, relay, ana); got != id[1] {
		t.Errorf("ana's revoke mailbox holds the revokes of %q, want the run's %s", got, id[1])
	}

	if code, _, errs := ana.access("pass", "web-1/pg", "--name", "nightly", "--", "sh", "-c", "kill -TERM $$"); code != 128+15 || !strings.HasPrefix(errs, "nightly may use") {
		t.Errorf("a command ended by a signal: exit %d, %q", code, errs)
	}
	ana.refuses(1, `"No Name" cannot name a command in the audit`, "pass", "web-1/pg", "--name", "No Name", "--", "true")
	ana.refuses(1, "a command passes nothing on: leave --more out", "pass", "web-1/pg", "--more", "1", "--", "true")
	lend = func(string, *orgid.Identity, io.Writer) (string, func(), error) {
		return "", nil, errors.New("no port")
	}
	ana.refuses(1, "no port", "pass", "web-1/pg", "--", "true")
	if out := ana.accessOK(); strings.Contains(out, "end it: nfltr access revoke") {
		t.Errorf("a pass of a run that did not start stands: %q", out)
	}
}

func TestRunNameOf(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"/usr/bin/claude": "claude", "./Report Maker.EXE": "report-maker", "--": "command", "a" + strings.Repeat("b", 40): "a" + strings.Repeat("b", 31), "._x": "x"} {
		if got := runNameOf(in); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

func TestParseUntil(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("CET", 3600)
	now := time.Date(2026, 1, 2, 17, 30, 0, 0, loc) // a Friday
	at := func(d, h, m int) time.Time { return time.Date(2026, 1, d, h, m, 0, 0, loc) }
	for in, want := range map[string]time.Time{
		"18:00": at(2, 18, 0), "17:30": at(3, 17, 30), "09:05": at(3, 9, 5),
		"fri": at(2, 18, 0), "Friday": at(2, 18, 0), "sat": at(3, 18, 0), "thu": at(8, 18, 0),
		"2026-01-05": at(5, 18, 0), "2026-01-05 07:15": at(5, 7, 15),
		"2026-01-05T07:15:00Z": time.Date(2026, 1, 5, 7, 15, 0, 0, time.UTC),
	} {
		if got, err := parseUntil(in, now); err != nil || !got.Equal(want) {
			t.Errorf("%s: %v %v, want %v", in, got, err, want)
		}
	}
	if got, _ := parseUntil("fri", at(2, 18, 0)); !got.Equal(at(9, 18, 0)) {
		t.Errorf("fri, on a Friday at 18:00: %v, want the next", got)
	}
	for _, in := range []string{"", "fr", "someday", "25:00", "2h"} {
		if got, err := parseUntil(in, now); err == nil {
			t.Errorf("%q: %v", in, got)
		}
	}
	if got := passEnd(at(2, 18, 0), now); got != at(2, 18, 0).Local().Format("15:04") {
		t.Errorf("an end today: %q", got)
	}
}

// mailedRevokes are the ids whose revokes h's machine holds out in its
// revoke mailbox.
func mailedRevokes(t *testing.T, relay *approveRelay, h *harness) string {
	t.Helper()
	id, err := orgid.Load(memberDir(h.env))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := id.Certificate()
	if err != nil {
		t.Fatal(err)
	}
	key, err := orglog.KeyID(cert.Leaf.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	relay.mu.Lock()
	defer relay.mu.Unlock()
	box := relay.boxes[orgid.RevokeMailbox(id.OrgID(), key)]
	if len(box) == 0 {
		return ""
	}
	var rm orgid.RevokeMessage
	if err := json.Unmarshal(box[len(box)-1].Payload, &rm); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, r := range rm.Revokes {
		lines = append(lines, string(r))
	}
	return revokedIDs(t, []byte(strings.Join(lines, "\n")))
}
