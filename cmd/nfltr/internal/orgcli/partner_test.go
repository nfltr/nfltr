// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// owner is an organisation's owner machine with its recovery key file.
func owner(t *testing.T) (*harness, string) {
	t.Helper()
	h := newHarness(t)
	rec := filepath.Join(h.tmp, "recovery.key")
	h.ok("init", "--groups", "web", "--recovery-out", rec)
	return h, rec
}

// rotated rotates h's organisation an hour on and returns what rotate
// printed.
func rotated(t *testing.T, h *harness, rec string) string {
	t.Helper()
	h.setNow(h.clock().Add(time.Hour))
	code, out, errs := h.run(bothKeys(t, rec), "rotate", "--recovery-key-file", "-")
	if code != 0 {
		t.Fatalf("rotate: exit %d %s", code, errs)
	}
	return out
}

// member makes h a machine of an organisation as far as nfltr org
// partner asks: it holds a certificate file in its machine directory.
func member(t *testing.T, h *harness) {
	t.Helper()
	dir := filepath.Join(h.env.dir, "machine")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, orgmachine.CertFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func recordIn(t *testing.T, path string) (orglog.Record, orglog.Root) {
	t.Helper()
	var r orglog.Record
	if err := json.Unmarshal(readFile(t, path), &r); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	at, err := orglog.CheckRecord(r)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return r, at
}

// nfltr org rotate writes the rotation's record beside the organisation
// and says, in one line, to send it by hand and which command takes it;
// nfltr org status shows the root's rotate position and date, 0 before
// any rotation (the relay's spec/partnerroot "What the user sees").
func TestRotateWritesTheRecordAndSaysToSendIt(t *testing.T) {
	t.Parallel()
	h, rec := owner(t)
	if _, out, _ := h.run("", "status"); !strings.Contains(out, "rotate position 0 (never rotated)") {
		t.Fatalf("status before any rotation names no rotate position:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(h.env.dir, RotationFile)); err == nil {
		t.Fatal("a record file exists before any rotation")
	}
	out := rotated(t, h, rec)
	path := filepath.Join(h.env.dir, RotationFile)
	want := "Send " + path + " to the organisations that work with this one (its vendors and customers), by hand: a relay can keep the rotation from them, and nfltr org partner FILE on their machines takes the file with no relay.\n"
	if !strings.Contains(out, want) {
		t.Fatalf("rotate did not say to send the record file:\n%s\nwant the line:\n%s", out, want)
	}
	_, at := recordIn(t, path)
	if at.N == 0 {
		t.Fatal("the record file holds no rotate entry")
	}
	_, st, _ := h.run("", "status")
	if !strings.Contains(st, "(rotated "+at.At+"), root key "+at.Key) || strings.Contains(st, "never rotated") || strings.Contains(st, "\nroot key") {
		t.Fatalf("status after the rotation does not show the record's root key, position and date (%s, %d, %s):\n%s", at.Key, at.N, at.At, st)
	}
	// A second rotation replaces the file with the newest record.
	rotated(t, h, rec)
	if _, at2 := recordIn(t, path); at2.N <= at.N {
		t.Fatalf("the second rotation's file is at position %d, the first's %d", at2.N, at.N)
	}
}

// nfltr org partner FILE takes the record another organisation's owner
// sent, says what the machine holds now and the next step, changes
// nothing run again, and nfltr org status lists the organisation with
// its root key, rotate position and last confirmation.
func TestPartnerTakesTheRecordByHand(t *testing.T) {
	t.Parallel()
	a, rec := owner(t)
	rotated(t, a, rec)
	file := filepath.Join(a.env.dir, RotationFile)
	_, at := recordIn(t, file)
	id, err := orgid.OrgIDOfKey(at.First)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := owner(t)
	member(t, b)
	out := b.ok("partner", file)
	if !strings.Contains(out, "organisation "+id+": this machine now holds root key "+at.Key) || !strings.Contains(out, "Next: nfltr org status shows it") {
		t.Fatalf("partner: %s", out)
	}
	if out := b.ok("partner", file); !strings.Contains(out, "already holds root key "+at.Key) || !strings.Contains(out, "nothing was changed") {
		t.Fatalf("partner run again: %s", out)
	}
	code, out, _ := b.run(string(readFile(t, file)), "partner", "-")
	if code != 0 || !strings.Contains(out, "nothing was changed") {
		t.Fatalf("partner from stdin: exit %d %s", code, out)
	}
	_, st, _ := b.run("", "status")
	if !strings.Contains(st, "other organisations this machine holds") || !strings.Contains(st, "  "+id+"  root key "+at.Key+", rotate position ") || !strings.Contains(st, "last confirmed "+b.clock().UTC().Format(time.RFC3339)) {
		t.Fatalf("status does not list the organisation held:\n%s", st)
	}
	if _, st, _ := a.run("", "status"); strings.Contains(st, "other organisations") {
		t.Fatalf("a machine that holds no other organisation lists some:\n%s", st)
	}
}

// Each refusal of nfltr org partner changes nothing and names the next
// step: an older record than the one held, a file that is no record, a
// record a recovery key did not sign, the machine's own organisation, a
// machine in no organisation, another member log under an id it follows
// (a yes at a terminal or --yes).
func TestPartnerRefusals(t *testing.T) {
	t.Parallel()
	a, rec := owner(t)
	rotated(t, a, rec)
	file := filepath.Join(a.env.dir, RotationFile)
	first := filepath.Join(a.tmp, "first.json")
	if err := os.WriteFile(first, readFile(t, file), 0o600); err != nil {
		t.Fatal(err)
	}
	rotated(t, a, rec)
	b, _ := owner(t)
	refused := func(what string, wants []string, stdin string, args ...string) {
		t.Helper()
		before, _ := os.ReadFile(filepath.Join(b.env.dir, "machine", orgid.PartnersFile))
		code, out, errs := b.run(stdin, args...)
		if code == 0 {
			t.Fatalf("%s: exit 0: %s", what, out)
		}
		for _, w := range wants {
			if !strings.Contains(errs, w) {
				t.Errorf("%s: the refusal lacks %q: %s", what, w, errs)
			}
		}
		if after, _ := os.ReadFile(filepath.Join(b.env.dir, "machine", orgid.PartnersFile)); string(after) != string(before) {
			t.Errorf("%s: the refusal changed what the machine holds", what)
		}
	}
	refused("a machine in no organisation", []string{"nfltr join", "nothing was changed"}, "", "partner", file)
	member(t, b)
	b.ok("partner", file)
	refused("an older record", []string{"already holds a newer root", "nothing was changed", "nfltr org rotate"}, "", "partner", first)
	refused("no file", []string{"nothing was changed"}, "", "partner", filepath.Join(b.tmp, "none.json"))
	refused("a file that is no record", []string{RotationFile, "nothing was changed"}, "not json", "partner", "-")
	if code, _, errs := b.run("", "partner"); code != 2 || !strings.Contains(errs, "usage: nfltr org partner FILE") {
		t.Errorf("no argument: exit %d %s", code, errs)
	}
	// A rotate entry the first record's is swapped for another log's.
	c, crec := owner(t)
	rotated(t, c, crec)
	ra, _ := recordIn(t, file)
	rc, _ := recordIn(t, filepath.Join(c.env.dir, RotationFile))
	mixed, _ := json.Marshal(orglog.Record{Genesis: ra.Genesis, Rotate: rc.Rotate})
	refused("another log's rotate entry", []string{"nothing was changed", "nfltr org rotate"}, string(mixed), "partner", "-")
	own, _ := json.Marshal(orglog.Record{Genesis: firstGenesis(t, b)})
	refused("the machine's own organisation", []string{"own organisation", "nothing was changed"}, string(own), "partner", "-")
	// Another member log under an id this machine follows: what a thief
	// of the first root key signs. Refused without a terminal; --yes
	// replaces it.
	second, _ := json.Marshal(orglog.Record{Genesis: secondGenesis(t, a)})
	refused("another member log, no terminal", []string{"--yes", "nothing was changed"}, string(second), "partner", "-")
	b.env.confirm = func(q string) (bool, error) {
		if !strings.Contains(q, "drops the one followed") {
			t.Errorf("the question does not name what is lost: %s", q)
		}
		return false, nil
	}
	refused("another member log, answered no", []string{"nothing was changed"}, string(second), "partner", "-")
	b.env.confirm = nil
	if code, out, errs := b.run(string(second), "partner", "--yes", "-"); code != 0 || !strings.Contains(out, "now holds root key") {
		t.Fatalf("another member log with --yes: exit %d %s %s", code, out, errs)
	}
}

// firstGenesis is the genesis entry of h's own member log.
func firstGenesis(t *testing.T, h *harness) []byte {
	t.Helper()
	lines := strings.Split(string(readFile(t, filepath.Join(h.env.dir, orgissuer.MemberLogFile))), "\n")
	return []byte(lines[0])
}

// secondGenesis is another genesis under the first root key of h's
// organisation, naming recovery keys of the signer's own: what a thief of
// that key signs.
func secondGenesis(t *testing.T, h *harness) []byte {
	t.Helper()
	g, err := orglog.Parse(firstGenesis(t, h))
	if err != nil {
		t.Fatal(err)
	}
	var first *ecdsa.PrivateKey
	for _, k := range h.keys.keys {
		if id, _ := orglog.KeyID(k.Public()); id == g.By {
			first = k
		}
	}
	if first == nil {
		t.Fatal("the harness holds no first root key")
	}
	id, err := orgpki.OrgID(first.Public())
	if err != nil {
		t.Fatal(err)
	}
	r1, _, _ := ed25519.GenerateKey(rand.Reader)
	r2, _, _ := ed25519.GenerateKey(rand.Reader)
	line, err := orgpki.MemberLogGenesis(first, id, "thief", [2]crypto.PublicKey{r1, r2}, h.clock())
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// A machine that took one change of another organisation's keys refuses a
// file that leaves it out until a person says whose it is.
func TestPartnerForkAsksAPerson(t *testing.T) {
	t.Parallel()
	a, rec := owner(t)
	dir := t.TempDir()
	saved := map[string][]byte{}
	for _, n := range dirEntries(t, a.env.dir) {
		saved[n] = readFile(t, filepath.Join(a.env.dir, n))
	}
	rotated(t, a, rec)
	mine := filepath.Join(dir, "mine.json")
	if err := os.WriteFile(mine, readFile(t, filepath.Join(a.env.dir, RotationFile)), 0o600); err != nil {
		t.Fatal(err)
	}
	for n, b := range saved { // the same two keys, another root: a thief of both
		if err := os.WriteFile(filepath.Join(a.env.dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rotated(t, a, rec)
	theirs := filepath.Join(a.env.dir, RotationFile)
	b, _ := owner(t)
	member(t, b)
	b.ok("partner", mine)
	if code, _, errs := b.run("", "partner", theirs); code != 1 || !strings.Contains(errs, "part at a change of its keys") || !strings.Contains(errs, "nothing was changed") || !strings.Contains(errs, "--yes") {
		t.Fatalf("a fork, no terminal: exit %d %s", code, errs)
	}
	var q string
	answer := false
	b.env.confirm = func(s string) (bool, error) { q = s; return answer, nil }
	if code, _, errs := b.run("", "partner", theirs); code != 1 || !strings.Contains(q, "not through this relay") || !strings.Contains(errs, "nothing was changed") {
		t.Fatalf("a fork, answered no: exit %d %s (asked %q)", code, errs, q)
	}
	answer = true
	if code, out, errs := b.run("", "partner", theirs); code != 0 || !strings.Contains(out, "now holds root key") {
		t.Fatalf("a fork, answered yes: exit %d\n%s%s", code, out, errs)
	}
	_, want := recordIn(t, theirs)
	if ps, err := orgid.LoadPartners(filepath.Join(b.env.dir, "machine")); err != nil || len(ps.All()) != 1 || ps.All()[0].Root != want.Key {
		t.Fatalf("a restart holds %v (%v), want root %s", ps.All(), err, want.Key)
	}
}

func dirEntries(t *testing.T, dir string) (files []string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Type().IsRegular() {
			files = append(files, e.Name())
		}
	}
	return files
}
