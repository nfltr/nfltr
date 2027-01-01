// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// nfltr org init with no --recovery-out writes the recovery key to a fixed
// private place under the user's home (the key 0600, its directory 0700),
// never the working directory (a git checkout, pushed), and says where it
// went and that it moves offline.
func TestInitDefaultRecoveryIsPrivateUnderHome(t *testing.T) {
	h := newHarness(t)
	h.setNow(time.Now())
	h.env.self = func() (string, error) { return "", os.ErrNotExist }
	t.Chdir(h.tmp)
	code, out, errs := h.run("", "init")
	if code != 0 {
		t.Fatalf("init: exit %d\n%s%s", code, out, errs)
	}
	want := filepath.Join(h.home, "nfltr-recovery", recoveryFile)
	if fi, err := os.Stat(want); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%s: %v %v", want, fi, err)
	}
	if fi, err := os.Stat(filepath.Dir(want)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("%s: %v %v", filepath.Dir(want), fi, err)
	}
	if _, err := os.Stat(filepath.Join(h.tmp, recoveryFile)); !os.IsNotExist(err) {
		t.Fatalf("init wrote the recovery key to the working directory: %v", err)
	}
	if !strings.Contains(out, "The recovery key is in "+want+": move it offline now.") {
		t.Fatalf("init does not say where the recovery key went:\n%s", out)
	}
}

// The default place inside a git work tree (a home kept in git) is
// refused before anything is made, naming --recovery-out; a path named
// explicitly is the owner's choice and is written.
func TestInitRefusesDefaultRecoveryInGitWorkTree(t *testing.T) {
	h := newHarness(t)
	h.setNow(time.Now())
	h.env.self = func() (string, error) { return "", os.ErrNotExist }
	if err := os.MkdirAll(filepath.Join(h.home, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	code, out, errs := h.run("", "init")
	rec := filepath.Join(h.home, "nfltr-recovery", recoveryFile)
	if code != 1 || !strings.Contains(errs, "git work tree "+h.home) || !strings.Contains(errs, "nfltr org init --recovery-out ") || !strings.Contains(errs, "nothing was made") {
		t.Fatalf("init with the default inside a git work tree: exit %d, want 1 naming --recovery-out\n%s%s", code, out, errs)
	}
	initMadeNothing(t, h, rec)
	if _, err := os.Stat(filepath.Dir(rec)); !os.IsNotExist(err) {
		t.Fatalf("the refused init made %s: %v", filepath.Dir(rec), err)
	}
	explicit := filepath.Join(h.home, "keys", "recovery.key")
	if err := os.MkdirAll(filepath.Dir(explicit), 0o700); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := h.run("", "init", "--recovery-out", explicit); code != 0 {
		t.Fatalf("init --recovery-out inside a git work tree: exit %d\n%s%s", code, out, errs)
	}
	if _, err := os.Stat(explicit); err != nil {
		t.Fatal(err)
	}
}

// An init stopped after it made the organisation (here: the relay lost
// while this machine joined; Ctrl-C there is the same) said "nothing to
// do" when run again and left this machine out of its own organisation.
// Run again, it now joins this machine, delegates it the member log, and
// names the next step; a third run changes nothing and says so.
func TestInitRunAgainFinishesAStoppedInit(t *testing.T) {
	h := newHarness(t)
	h.setNow(time.Now())
	box := newMemBox()
	calls := 0
	h.env.mailbox = func() (orgenrol.Mailbox, error) {
		if calls++; calls == 2 { // initRefusal's check passes; the join's relay is gone
			return nil, errors.New("relay unreachable")
		}
		return box, nil
	}
	h.env.self = func() (string, error) { return "laptop", nil }
	rec := filepath.Join(h.tmp, "recovery.key")
	if code, out, errs := h.run("", "init", "--recovery-out", rec); code != 1 || !strings.Contains(errs, "did not join it") {
		t.Fatalf("the stopped init: exit %d\n%s%s", code, out, errs)
	}
	code, out, errs := h.run("", "init", "--recovery-out", rec)
	if code != 0 || !strings.Contains(out, "this machine (laptop) is in it") || !strings.Contains(out, "Next: nfltr") || strings.Contains(out, "nothing to do") {
		t.Fatalf("init run again: exit %d, want it to finish\n%s%s", code, out, errs)
	}
	if _, err := orgmachine.Open(filepath.Join(h.env.dir, "machine")); err != nil {
		t.Fatalf("init run again joined no machine: %v", err)
	}
	if st := h.memberState(t); adminName(st) != "laptop" {
		t.Fatalf("the log's admins %v, want laptop", st.Admins)
	}
	code, out, errs = h.run("", "init", "--recovery-out", rec)
	if code != 0 || !strings.Contains(out, "and this machine is in it: nothing to do") || !strings.Contains(out, "Next: nfltr machines add <name>") {
		t.Fatalf("init on a finished organisation: exit %d\n%s%s", code, out, errs)
	}
}

// An init stopped before it made the organisation left keys of an
// organisation that never was; run again it failed on the first of them
// ("file exists", after asking the passphrase twice). It now refuses
// before anything, naming the files to remove and the command to run.
func TestInitRefusesLeftoversOfAStoppedInit(t *testing.T) {
	h := newHarness(t)
	if err := os.MkdirAll(h.env.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	left := filepath.Join(h.env.dir, "issuer.key")
	if err := os.WriteFile(left, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := filepath.Join(h.tmp, "recovery.key")
	code, out, errs := h.run("", "init", "--recovery-out", rec)
	if code != 1 || !strings.Contains(errs, "stopped before it made the organisation") || !strings.Contains(errs, "rm "+left) || !strings.Contains(errs, "nfltr org init") {
		t.Fatalf("init over a stopped init's leftovers: exit %d, want 1 naming rm %s\n%s%s", code, left, out, errs)
	}
	if len(h.keys.summaries) != 0 {
		t.Fatalf("the refused init asked the root: %q", h.keys.summaries)
	}
}

// An init stopped before it installed this machine's service (Ctrl-C, or a
// service manager that refused) said "nothing to do" when run again and
// left the organisation with no service; it now installs it.
func TestInitRunAgainInstallsAMissingService(t *testing.T) {
	h := newHarness(t)
	h.setNow(time.Now())
	box := newMemBox()
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	h.env.self = func() (string, error) { return "laptop", nil }
	installed := false
	h.env.installed = func() bool { return installed }
	h.env.daemon = func(io.Writer) error { return errors.New("launchctl bootstrap: no GUI session") }
	rec := filepath.Join(h.tmp, "recovery.key")
	if code, out, errs := h.run("", "init", "--recovery-out", rec); code != 0 {
		t.Fatalf("init: exit %d\n%s%s", code, out, errs)
	}
	h.env.daemon = func(io.Writer) error { installed = true; return nil }
	code, out, errs := h.run("", "init", "--recovery-out", rec)
	if code != 0 || !installed || !strings.Contains(out, "This machine keeps it running as its service") {
		t.Fatalf("init run again without its service: exit %d, installed %v\n%s%s", code, installed, out, errs)
	}
	h.env.daemon = func(io.Writer) error { t.Fatal("init installed the service again"); return nil }
	if code, out, errs := h.run("", "init", "--recovery-out", rec); code != 0 || !strings.Contains(out, "nothing to do") {
		t.Fatalf("init on a finished organisation: exit %d\n%s%s", code, out, errs)
	}
}

// smoke-test-demo row 22: an organisation whose init finished on a machine
// with no relay account, which gets one later. Run again, init asked the
// root's passphrase to join it (it inferred a stopped init from the
// missing join) and failed with no terminal. Only an init that left its
// in-progress marker is finished; this one changes nothing and says so.
func TestInitRunAgainOnAFinishedInitAsksNothing(t *testing.T) {
	h := newHarness(t)
	h.setNow(time.Now())
	h.env.self = func() (string, error) { return "", os.ErrNotExist }
	rec := filepath.Join(h.tmp, "recovery.key")
	if code, out, errs := h.run("", "init", "--groups", "app", "--recovery-out", rec); code != 0 {
		t.Fatalf("init: exit %d\n%s%s", code, out, errs)
	}
	h.env.self = func() (string, error) { return "own3", nil } // its relay account, after the init
	sigs := len(h.keys.summaries)
	code, out, errs := h.run("", "init", "--recovery-out", rec)
	if code != 0 || !strings.Contains(out, "nothing to do") {
		t.Fatalf("init run again on a finished organisation: exit %d, want 0 and nothing to do\n%s%s", code, out, errs)
	}
	if got := h.keys.summaries[sigs:]; len(got) != 0 {
		t.Fatalf("init run again on a finished organisation asked the root: %q", got)
	}
	if _, err := os.Stat(filepath.Join(h.env.dir, "machine")); !os.IsNotExist(err) {
		t.Fatalf("init run again on a finished organisation joined this machine: %v", err)
	}
}

// A stopped init run again with no terminal (the file root's passphrase
// is read there) refuses before it asks or changes anything, naming the
// command to run at a terminal; run there, it finishes.
func TestInitRunAgainWithNoTerminalNamesTheWayOut(t *testing.T) {
	h := newHarness(t)
	h.setNow(time.Now())
	pass := func(string) ([]byte, error) { return []byte("a passphrase long enough"), nil }
	h.env.roots[orgpki.RootFile] = fileRoot{dir: h.env.dir, passphrase: pass}
	box := newMemBox()
	calls := 0
	h.env.mailbox = func() (orgenrol.Mailbox, error) {
		if calls++; calls == 2 { // initRefusal's check passes; the join's relay is gone
			return nil, errors.New("relay unreachable")
		}
		return box, nil
	}
	h.env.self = func() (string, error) { return "laptop", nil }
	rec := filepath.Join(h.tmp, "recovery.key")
	if code, out, errs := h.run("", "init", "--root", "file", "--recovery-out", rec); code != 1 {
		t.Fatalf("the stopped init: exit %d\n%s%s", code, out, errs)
	}
	ttyName = filepath.Join(h.tmp, "no-tty")
	t.Cleanup(func() { ttyName = defaultTTYName })
	h.env.roots[orgpki.RootFile] = fileRoot{dir: h.env.dir, passphrase: ttyPassphrase(io.Discard)}
	code, out, errs := h.run("", "init", "--recovery-out", rec)
	if code != 1 || !strings.Contains(errs, "run it at a terminal: nfltr org init") || !strings.Contains(errs, "nothing was changed") {
		t.Fatalf("a stopped init run again with no terminal: exit %d, want 1 naming nfltr org init at a terminal\n%s%s", code, out, errs)
	}
	if _, err := os.Stat(filepath.Join(h.env.dir, "machine")); !os.IsNotExist(err) {
		t.Fatalf("the refused re-run joined this machine: %v", err)
	}
	ttyName = filepath.Join(h.tmp, "tty") // a terminal attached
	if err := os.WriteFile(ttyName, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.env.roots[orgpki.RootFile] = fileRoot{dir: h.env.dir, passphrase: pass}
	if code, out, errs := h.run("", "init", "--recovery-out", rec); code != 0 || !strings.Contains(out, "this machine (laptop) is in it") {
		t.Fatalf("the stopped init run again at a terminal: exit %d\n%s%s", code, out, errs)
	}
}
