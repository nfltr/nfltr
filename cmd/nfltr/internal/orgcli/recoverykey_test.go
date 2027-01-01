// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// bothKeys is both recovery keys nfltr org init wrote to rec, one after the
// other: what nfltr org rotate --recovery-key-file - reads.
func bothKeys(t *testing.T, rec string) string {
	t.Helper()
	return string(readFile(t, rec)) + string(readFile(t, rec+secondFile))
}

func recoveryKey(t *testing.T, file string) ed25519.PrivateKey {
	t.Helper()
	k, err := orgissuer.ReadKey(readFile(t, file), orgissuer.PEMRecovery)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// keysOf is h's organisation's keys as its member log says.
func (h *harness) keysOf(t *testing.T) orglog.Keys {
	t.Helper()
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	return iss.Keys()
}

// oldOrg makes h's new organisation one an nfltr before v2.1.146 made: its
// genesis lets one recovery key replace the root.
func (h *harness) oldOrg(t *testing.T, rec string) {
	t.Helper()
	root := h.rootKey(t)
	enc := func(k crypto.PublicKey) string {
		s, err := orglog.EncodeKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	orgID, err := orgpki.OrgID(root.Public())
	if err != nil {
		t.Fatal(err)
	}
	body, err := orglog.Body(orglog.Genesis{Name: "org", Root: enc(root.Public()), Domains: []string{orgid.Domain(orgID)},
		Recovery: []string{enc(recoveryKey(t, rec).Public()), enc(recoveryKey(t, rec+secondFile).Public())}})
	if err != nil {
		t.Fatal(err)
	}
	g, err := orglog.Sign(root, orglog.Entry{V: 1, N: 1, Prev: orglog.ZeroID, Op: orglog.OpGenesis, At: h.clock().UTC().Format(time.RFC3339), Body: body})
	if err != nil {
		t.Fatal(err)
	}
	cp, err := firstCheckpoint(root, [][]byte{g}, orglog.Numbers{}, h.clock())
	if err != nil {
		t.Fatal(err)
	}
	for name, line := range map[string][]byte{orgissuer.MemberLogFile: g, orgissuer.CheckpointFile: cp} {
		if err := os.WriteFile(filepath.Join(h.env.dir, name), append(line, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if h.keysOf(t).Joint {
		t.Fatal("the old organisation's root needs two keys")
	}
}

func recoveryOrg(t *testing.T) (*harness, string) {
	t.Helper()
	h := newHarness(t)
	rec := filepath.Join(h.home, "nfltr-recovery", recoveryFile)
	h.initRoot("--groups", "web")
	h.setNow(h.clock().Add(time.Hour))
	return h, rec
}

// A lost or stolen recovery key, either of the two, is replaced with the
// root and the other: one command, the new key 0600 where init writes it,
// the old one put aside, no key in what it prints, and the checkpoint names
// the entry. The replaced key then rotates nothing and the new one does.
func TestRecoveryKeyReplacesEither(t *testing.T) {
	t.Parallel()
	for at, name := range []string{"the first", "the second"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, rec := recoveryOrg(t)
			files := [2]string{rec, rec + secondFile}
			gone, keep := files[at], files[1-at]
			before, stolen := h.keysOf(t), readFile(t, gone)
			signed := len(h.keys.summaries)
			code, out, errs := h.run("", "recovery-key", "--keep", keep, "--yes")
			if code != 0 {
				t.Fatalf("exit %d\n%s%s", code, out, errs)
			}
			if n := len(h.keys.summaries) - signed; n != 1 {
				t.Errorf("the root was asked %d times, want one approval for the entry and the checkpoint", n)
			}
			k := h.keysOf(t)
			if k.Recovery[1-at] != before.Recovery[1-at] || k.Recovery[at] == before.Recovery[at] || k.RecoveryChange[at].Old != before.Recovery[at] || keyID(recoveryKey(t, gone)) != k.Recovery[at] {
				t.Fatalf("keys %v, before %v", k.Recovery, before.Recovery)
			}
			if fi, err := os.Stat(gone); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("the new key's file: %v %v", fi, err)
			}
			if old, _ := filepath.Glob(gone + ".replaced-*"); len(old) != 1 || !bytes.Equal(readFile(t, old[0]), stolen) {
				t.Errorf("the old key put aside: %v", old)
			}
			for _, w := range []string{"in place of " + before.Recovery[at], gone, "move it offline", "nfltr org status", RotationFile} {
				if !strings.Contains(out, w) {
					t.Errorf("the answer lacks %q:\n%s", w, out)
				}
			}
			if strings.Contains(out+errs+h.logFile(), "PRIVATE KEY") {
				t.Error("a private key is printed or logged")
			}
			cp, err := orglog.ParseCheckpoint(h.memberCheckpoint(t))
			if ch := h.memberLines(t); err != nil {
				t.Fatal(err)
			} else if last, err := orglog.Parse(ch[len(ch)-1]); err != nil || last.Op != orglog.OpRecoveryKeys || cp.Head != last.ID() {
				t.Errorf("the checkpoint names %s, want the entry %s (%v)", cp.Head, last.ID(), err)
			}
			_, status, _ := h.run("", "status")
			if !strings.Contains(status, k.Recovery[at]+" (in place of "+before.Recovery[at]) || !strings.Contains(status, "two of the root and the two recovery keys") {
				t.Errorf("status does not show the change:\n%s", status)
			}
			code, _, errs = h.run(string(stolen)+string(readFile(t, keep)), "rotate", "--recovery-key-file", "-")
			if code != 1 || !strings.Contains(errs, "was replaced on") {
				t.Errorf("rotate with the replaced key: exit %d %s", code, errs)
			}
			h.setNow(h.clock().Add(time.Hour))
			if code, out, errs := h.run("", "rotate", "--recovery-key-file", rec); code != 0 || !strings.Contains(out, "certified by both recovery keys") {
				t.Errorf("rotate with the new key, its other half found beside it: exit %d\n%s%s", code, out, errs)
			}
			if code, _, errs := h.run("", "recovery-key", "--keep", keep, "--yes"); code != 0 {
				t.Errorf("a second replacement, after the rotation: exit %d %s", code, errs)
			}
		})
	}
}

// What nfltr org recovery-key and nfltr org rotate refuse, each before the
// root is asked and with nothing written, and what to do next.
func TestRecoveryKeyRefusals(t *testing.T) {
	t.Parallel()
	h, rec := recoveryOrg(t)
	other := filepath.Join(h.tmp, "other.key")
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	if err := orgissuer.WriteKey(other, orgissuer.PEMRecovery, k, true); err != nil {
		t.Fatal(err)
	}
	alone := filepath.Join(h.tmp, "alone.key")
	if err := os.WriteFile(alone, readFile(t, rec), 0o600); err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(h.tmp, "second.key")
	if err := os.WriteFile(second, readFile(t, rec+secondFile), 0o600); err != nil {
		t.Fatal(err)
	}
	asked := 0
	h.env.confirm = func(string) (bool, error) { asked++; return false, nil }
	for _, c := range []struct {
		name  string
		stdin string
		args  []string
		code  int
		wants []string
	}{
		{"no key", "", []string{"recovery-key"}, 2, []string{"usage: nfltr org recovery-key --keep FILE"}},
		{"no file", "", []string{"recovery-key", "--keep", rec + ".none", "--yes"}, 1, []string{"nothing was changed"}},
		{"another organisation's key", "", []string{"recovery-key", "--keep", other, "--yes"}, 1, []string{"not this organisation's recovery key", "nothing was changed"}},
		{"both keys", bothKeys(t, rec), []string{"recovery-key", "--keep", "-", "--yes"}, 1, []string{"one recovery key", "nothing was changed"}},
		{"a file that holds another key", "", []string{"recovery-key", "--keep", rec, "--recovery-out", other, "--yes"}, 1, []string{other + " exists", "not written over", "--recovery-out", "nothing was changed"}},
		{"the kept key's own file", "", []string{"recovery-key", "--keep", rec, "--recovery-out", rec, "--yes"}, 1, []string{"not written over", "nothing was changed"}},
		{"answered no", "", []string{"recovery-key", "--keep", rec}, 1, []string{"nothing was changed"}},
		{"rotate with the first alone", "", []string{"rotate", "--recovery-key-file", alone}, 1, []string{"both recovery keys", "recovery key 1 alone", "Give recovery key 2", "nfltr org recovery-key --keep", "nothing was made"}},
		{"rotate with the second alone", "", []string{"rotate", "--recovery-key-file", second}, 1, []string{"recovery key 2 alone", "Give recovery key 1", "nothing was made"}},
		{"rotate with the first twice", "", []string{"rotate", "--recovery-key-file", alone, "--recovery-key-file", alone}, 1, []string{"recovery key 1 alone"}},
	} {
		before, files, signed := h.logFile()+string(bytes.Join(h.memberLines(t), nil)), dirNames(t, filepath.Dir(rec)), len(h.keys.summaries)
		code, out, errs := h.run(c.stdin, c.args...)
		if code != c.code {
			t.Errorf("%s: exit %d, want %d\n%s%s", c.name, code, c.code, out, errs)
		}
		for _, w := range c.wants {
			if !strings.Contains(errs, w) {
				t.Errorf("%s: the refusal lacks %q: %s", c.name, w, errs)
			}
		}
		if h.logFile()+string(bytes.Join(h.memberLines(t), nil)) != before || dirNames(t, filepath.Dir(rec)) != files || len(h.keys.summaries) != signed {
			t.Errorf("%s: the refusal changed or signed something", c.name)
		}
	}
	if asked != 1 {
		t.Errorf("asked %d questions, want one", asked)
	}
	h.env.confirm = nil
	if code, _, errs := h.run("", "recovery-key", "--keep", rec); code != 1 || !strings.Contains(errs, "--yes") {
		t.Errorf("no terminal: exit %d %s", code, errs)
	}
}

func dirNames(t *testing.T, dir string) string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return strings.Join(out, " ")
}

// A run that stopped, before the member log's entry or after it, is
// finished by the same command: one entry, one new key in its place.
func TestRecoveryKeyGoesOnWhereItStopped(t *testing.T) {
	t.Parallel()
	h, rec := recoveryOrg(t)
	second := rec + secondFile
	entries := func() (n int) {
		for _, l := range h.memberLines(t) {
			if e, err := orglog.Parse(l); err == nil && e.Op == orglog.OpRecoveryKeys {
				n++
			}
		}
		return n
	}
	// The key written, the entry not: the next run uses that key.
	_, next, _ := ed25519.GenerateKey(rand.Reader)
	if err := orgissuer.WriteKey(second+".new", orgissuer.PEMRecovery, next, true); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := h.run("", "recovery-key", "--keep", rec, "--yes"); code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	if k := h.keysOf(t); entries() != 1 || k.Recovery[1] != keyID(next) || keyID(recoveryKey(t, second)) != keyID(next) {
		t.Fatalf("%d entries, keys %v, want the key of the stopped run %s", entries(), k.Recovery, keyID(next))
	}
	// The entry written, the files not: back to what the stop left.
	old, _ := filepath.Glob(second + ".replaced-*")
	if err := errors.Join(os.Rename(second, second+".new"), os.Rename(old[0], second)); err != nil {
		t.Fatal(err)
	}
	code, out, errs := h.run("", "recovery-key", "--keep", rec) // no question: nothing is decided any more
	if code != 0 || entries() != 1 || keyID(recoveryKey(t, second)) != keyID(next) {
		t.Fatalf("exit %d, %d entries\n%s%s", code, entries(), out, errs)
	}
	if n := dirNames(t, filepath.Dir(rec)); strings.Contains(n, ".new") || strings.Count(n, ".replaced-") != 1 {
		t.Fatalf("left behind: %s", n)
	}
}

// An organisation made before v2.1.146: one recovery key rotates its root as
// before; the first change two keys sign asks first, saying what every
// machine needs, and after it one key alone replaces nothing.
func TestOldOrganisationTakesTheRuleOfTwo(t *testing.T) {
	t.Parallel()
	h, rec := recoveryOrg(t)
	h.oldOrg(t, rec)
	if _, out, _ := h.run("", "status"); !strings.Contains(out, "one recovery key alone") {
		t.Errorf("status does not say that one key replaces the root:\n%s", out)
	}
	if code, out, errs := h.run(string(readFile(t, rec)), "rotate", "--recovery-key-file", "-"); code != 0 || !strings.Contains(out, "certified by the recovery key;") {
		t.Fatalf("rotate with one key: exit %d\n%s%s", code, out, errs)
	}
	if h.keysOf(t).Joint {
		t.Fatal("one key's rotation brought the rule of two")
	}
	h.setNow(h.clock().Add(time.Hour))
	// The key that made this root alone cannot throw the other one out.
	if code, _, errs := h.run("", "recovery-key", "--keep", rec, "--yes"); code != 1 || !strings.Contains(errs, "count as one key") || !strings.Contains(errs, "nothing was changed") {
		t.Fatalf("the first key and the root it made: exit %d %s", code, errs)
	}
	var asked []string
	answer := false
	h.env.confirm = func(q string) (bool, error) { asked = append(asked, q); return answer, nil }
	both := []string{"rotate", "--recovery-key-file", rec, "--recovery-key-file", rec + secondFile}
	if code, _, errs := h.run("", both...); code != 1 || !strings.Contains(errs, "nothing was changed") || len(asked) != 1 || !strings.Contains(asked[0], "update every machine first") {
		t.Fatalf("both keys, answered no: exit %d %s, asked %q", code, errs, asked)
	}
	answer = true
	if code, out, errs := h.run("", both...); code != 0 || !strings.Contains(out, "certified by both recovery keys") {
		t.Fatalf("both keys: exit %d\n%s%s", code, out, errs)
	}
	if !h.keysOf(t).Joint {
		t.Fatal("two keys' rotation did not bring the rule of two")
	}
	h.setNow(h.clock().Add(time.Hour))
	if code, _, errs := h.run(string(readFile(t, rec)), "rotate", "--recovery-key-file", "-"); code != 1 || !strings.Contains(errs, "both recovery keys") {
		t.Fatalf("one key after the rule of two: exit %d %s", code, errs)
	}
	asked = nil
	if code, _, errs := h.run("", "recovery-key", "--keep", rec); code != 0 || len(asked) != 1 {
		t.Fatalf("replace the second key: exit %d %s, asked %q", code, errs, asked)
	}
}

// The first key replaced in an organisation of the old kind asks twice: for
// the rule, and for the key.
func TestOldOrganisationReplacesARecoveryKey(t *testing.T) {
	t.Parallel()
	h, rec := recoveryOrg(t)
	h.oldOrg(t, rec)
	var asked []string
	h.env.confirm = func(q string) (bool, error) { asked = append(asked, q); return true, nil }
	if code, out, errs := h.run("", "recovery-key", "--keep", rec+secondFile); code != 0 || !strings.Contains(out, "nfltr machines add") {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	if len(asked) != 2 || !strings.Contains(asked[0], "nfltr update") || !strings.Contains(asked[1], "Recovery key 1") {
		t.Fatalf("asked %q", asked)
	}
	if k := h.keysOf(t); !k.Joint || k.RecoveryChange[0].Cert == nil {
		t.Fatalf("keys %+v", k)
	}
}

// The root's machine replaces a recovery key when the issuer moved to
// another machine: the entry and the checkpoint go through the relay, and an
// invite made there names the new key.
func TestRecoveryKeyWithTheIssuerElsewhere(t *testing.T) {
	t.Parallel()
	root, far, relay, logBox := issuerMoved(t)
	rec := filepath.Join(root.tmp, "rec.key")
	code, out, errs := root.run("", "recovery-key", "--keep", rec+secondFile, "--recovery-out", rec, "--yes")
	if code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	k := far.keysOf(t)
	if k.Recovery[0] != keyID(recoveryKey(t, rec)) {
		t.Fatalf("the issuer's log has recovery keys %v, the new key is %s", k.Recovery, keyID(recoveryKey(t, rec)))
	}
	if len(root.published(t, relay, logBox)) == 0 {
		t.Fatal("the issuer published nothing")
	}
	v, err := readRoot(root.env)
	if err != nil {
		t.Fatal(err)
	}
	now := recoveryNow(root.env, v)
	if id, err := orglog.KeyID(now.PublicKey); err != nil || id != k.Recovery[0] {
		t.Fatalf("an invite would name recovery key %s (%v), want %s", id, err, k.Recovery[0])
	}
}

// refusedRoots are root keys whose owner does not say yes.
type refusedRoots struct{ rootKeys }

func (refusedRoots) OpenBatch(string, crypto.PublicKey, string, int) (batchSigner, error) {
	return nil, errors.New("wrong passphrase")
}

// A refused passphrase leaves no key behind that this run made, and never
// deletes one an earlier run left: the member log may name that one already.
func TestRecoveryKeyKeepsAnEarlierRunsKey(t *testing.T) {
	t.Parallel()
	h, rec := recoveryOrg(t)
	for k, r := range h.env.roots {
		h.env.roots[k] = refusedRoots{r}
	}
	left := rec + secondFile + ".new"
	run := func() {
		t.Helper()
		if code, out, errs := h.run("", "recovery-key", "--keep", rec, "--yes"); code == 0 || !strings.Contains(errs, "wrong passphrase") {
			t.Fatalf("exit %d\n%s%s", code, out, errs)
		}
	}
	run()
	if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the refused run left its new key: %v", err)
	}
	_, next, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := orgissuer.WriteKey(left, orgissuer.PEMRecovery, next, true); err != nil {
		t.Fatal(err)
	}
	run()
	if !recoveryKey(t, left).Equal(next) {
		t.Fatal("the refused run changed the key an earlier run left")
	}
}

// The owner's yes, that both recovery keys are in a safe place, spoke for the
// keys of before: a replacement takes it back, also one that goes on where a
// run stopped, and the status says no again. What is refused before the root
// signs leaves it. A key a stopped run left in its .new file is on this
// machine like any other.
func TestReplacedRecoveryKeyTakesTheYesBack(t *testing.T) {
	t.Parallel()
	h, _ := fileHarness(t) // the root is a file here: only its machine asks
	rec := filepath.Join(h.home, "nfltr-recovery", recoveryFile)
	h.ok("init", "--groups", "web")
	h.setNow(h.clock().Add(time.Hour))
	h.env.stdout, h.env.tty, h.env.confirm = io.Discard, func() bool { return true }, func(string) (bool, error) { return true, nil }
	second, usb := rec+secondFile, filepath.Join(h.tmp, "usb.key")
	yes := func(step string) {
		t.Helper()
		if err := askRecoverySafe(rec, true, h.env); err != nil || !orgissuer.RecoverySafe(h.env.dir) {
			t.Fatalf("setup, %s: the yes is not kept: %v", step, err)
		}
	}
	no := func(step string) {
		t.Helper()
		if s := signedSafe(t, h); s == nil || *s || RecoveryReminder(h.env.dir) == "" {
			t.Errorf("%s: the status says recovery_safe %v and nothing reminds, though the new key never left", step, s)
		}
	}
	if err := errors.Join(os.Rename(rec, usb), os.Remove(second)); err != nil {
		t.Fatal(err)
	}
	yes("both keys away")
	if code, _, _ := h.run("", "recovery-key", "--keep", filepath.Join(h.tmp, "none"), "--yes"); code == 0 || !orgissuer.RecoverySafe(h.env.dir) {
		t.Fatalf("exit %d: a command that changed nothing took the yes back", code)
	}
	code, out, errs := h.run("", "recovery-key", "--keep", usb, "--yes")
	if code != 0 || !strings.Contains(out, askLater) {
		t.Fatalf("exit %d, want the way to say yes again:\n%s%s", code, out, errs)
	}
	no("replaced")

	// The entry written, the file not yet in its place.
	if err := os.Rename(second, second+newFile); err != nil {
		t.Fatal(err)
	}
	if err := askRecoverySafe(rec, true, h.env); err != nil || orgissuer.RecoverySafe(h.env.dir) {
		t.Fatalf("a yes is taken with the new key still in %s (%v)", second+newFile, err)
	}
	if err := os.WriteFile(filepath.Join(h.env.dir, orgissuer.RecoverySafeFile), []byte("x\n"), 0o600); err != nil { // an nfltr from before says yes to it
		t.Fatal(err)
	}
	if code, out, errs := h.run("", "recovery-key", "--keep", usb, "--yes"); code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	no("a stopped run finished")
}

// TestStatusKeyLinesLeaveTheFingerprintLinesAlone: scripts read a join's
// fingerprints from the one line of nfltr org status that begins with the
// word root and the one that begins with recovery.
func TestStatusKeyLinesLeaveTheFingerprintLinesAlone(t *testing.T) {
	t.Parallel()
	for _, joint := range []bool{false, true} {
		lines := keyLines(orglog.Keys{Root: "r", Recovery: []string{"a", "b"}, Joint: joint})
		if len(lines) != 3 {
			t.Fatalf("joint %v: %q", joint, lines)
		}
		for _, l := range lines {
			if w := strings.Fields(l)[0]; w == "root" || w == "recovery" {
				t.Errorf("joint %v: %q begins with %q", joint, l, w)
			}
		}
	}
}
