// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// memBox is the relay's mailboxes in memory: appends (replace keys), pulls
// that wait for an append, acks.
type memBox struct {
	mu    sync.Mutex
	boxes map[string][]mailboxmsg.Envelope
	seq   uint64
	wake  chan struct{}
}

func newMemBox() *memBox {
	return &memBox{boxes: map[string][]mailboxmsg.Envelope{}, wake: make(chan struct{})}
}

func (b *memBox) Append(_ context.Context, box string, p []byte, o mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if o.ReplaceKey != "" {
		b.boxes[box] = slices.DeleteFunc(b.boxes[box], func(e mailboxmsg.Envelope) bool { return e.ReplaceKey == o.ReplaceKey })
	}
	b.seq++
	b.boxes[box] = append(b.boxes[box], mailboxmsg.Envelope{Seq: b.seq, ReplaceKey: o.ReplaceKey, Payload: p})
	close(b.wake)
	b.wake = make(chan struct{})
	return mailboxclient.Appended{Seq: b.seq}, nil
}

func (b *memBox) Pull(ctx context.Context, box string, after uint64, _ int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	t := time.NewTimer(wait)
	defer t.Stop()
	for {
		b.mu.Lock()
		var out []mailboxmsg.Envelope
		for _, e := range b.boxes[box] {
			if e.Seq > after {
				out = append(out, e)
			}
		}
		wake := b.wake
		b.mu.Unlock()
		if len(out) > 0 {
			return out, "owner", nil
		}
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-t.C:
			return nil, "owner", nil
		case <-wake:
		}
	}
}

func (b *memBox) Ack(_ context.Context, box string, through uint64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.boxes[box] = slices.DeleteFunc(b.boxes[box], func(e mailboxmsg.Envelope) bool { return e.Seq <= through })
	return nil
}

// nfltr org init on a machine with a relay account joins that machine to
// the new organisation under its account machine name, in the init's
// groups.
func TestInitJoinsThisMachine(t *testing.T) {
	h := newHarness(t)
	h.setNow(time.Now()) // the in-process issuer and the join sign at now
	box := newMemBox()
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	h.env.self = func() (string, error) { return "laptop", nil }
	code, out, errs := h.run("", "init", "--groups", "ops", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	if code != 0 {
		t.Fatalf("init: exit %d\n%s", code, errs)
	}
	m, err := orgmachine.Open(filepath.Join(h.env.dir, "machine"))
	if err != nil {
		t.Fatalf("init joined no machine: %v\n%s", err, errs)
	}
	cert, _ := m.Current()
	if cert.Subject.CommonName != "laptop" || !slices.Equal(cert.Subject.OrganizationalUnit, []string{"ops"}) {
		t.Fatalf("joined as %q in %q", cert.Subject.CommonName, cert.Subject.OrganizationalUnit)
	}
	if !strings.Contains(out, "Next: nfltr daemon install keeps the organisation running") {
		t.Fatalf("no note on keeping the organisation up:\n%s", out)
	}
	// A code this member machine signs itself, for its person within its
	// own groups, with no root prompt (make smoke-test-demo's
	// nfltr org token runs without a terminal).
	opens := len(h.keys.summaries)
	tok := strings.TrimSpace(h.ok("token", "--name", "db-1", "--group", "ops"))
	if len(h.keys.summaries) != opens {
		t.Fatalf("the code asked the root: %q", h.keys.summaries[opens:])
	}
	h.enrol(tok, "db-1")
	if code, _, _ := h.run("", "token", "--name", "db-2", "--group", "web"); code != 1 {
		t.Fatalf("a code outside this machine's groups: exit %d, want 1", code)
	}
}

// A machine with no relay certificate gets its organisation and one line
// on how to join it later.
func TestInitWithoutARelayAccountSaysHowToJoin(t *testing.T) {
	h := newHarness(t)
	h.env.self = func() (string, error) { return "", os.ErrNotExist }
	code, out, errs := h.run("", "init", "--groups", "ops", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	if code != 0 || !strings.Contains(out, "nfltr org token --name <this machine's name> --group ops") {
		t.Fatalf("init: exit %d\n%s%s", code, out, errs)
	}
	if _, err := os.Stat(filepath.Join(h.env.dir, "machine")); !os.IsNotExist(err) {
		t.Fatalf("a machine directory without a join: %v", err)
	}
}

// At a terminal, where a join installs the service too, init installs it
// once: a warning of the install (loginctl enable-linger refused) is read
// once.
func TestInitInstallsItsServiceOnce(t *testing.T) {
	t.Parallel()
	h, _ := fileHarness(t)
	h.setNow(time.Now())
	box := newMemBox()
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	h.env.self = func() (string, error) { return "home-server", nil }
	h.env.installed = func() bool { return false }
	h.env.tty = func() bool { return true }
	installs := 0
	h.env.daemon = func(io.Writer) error { installs++; return nil }
	_, out, errs := h.run("n\n", "init", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	if installs != 1 || !strings.Contains(out, "This machine keeps it running as its service") {
		t.Fatalf("init at a terminal installed the service %d times, want 1:\n%s%s", installs, out, errs)
	}
}

// nfltr org init with no flags: group all, the recovery
// key in ~/nfltr-recovery/nfltr-recovery.key (0600), the file root's passphrase asked
// twice (new, again), and three lines naming no certificate, CRL, issuer,
// serial, generation or organisation id.
func TestInitWithNoFlags(t *testing.T) {
	h, ty := fileHarness(t)
	h.setNow(time.Now())
	box := newMemBox()
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	h.env.self = func() (string, error) { return "home-server", nil }
	installs := 0
	h.env.daemon = func(io.Writer) error { installs++; return nil }
	t.Chdir(h.tmp)
	code, out, errs := h.run("", "init")
	if code != 0 {
		t.Fatalf("init: exit %d\n%s%s", code, out, errs)
	}
	if len(ty.prompts) != 2 {
		t.Fatalf("init asked %d passphrases %q, want 2 (new, again)", len(ty.prompts), ty.prompts)
	}
	rec := filepath.Join(h.home, "nfltr-recovery", recoveryFile)
	if fi, err := os.Stat(rec); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%s: %v %v", rec, fi, err)
	}
	want := "Your organisation is ready; this machine (home-server) is in it, in group all.\n" +
		"The recovery key is in " + rec + ": move it offline now.\n" +
		"The second one is in " + rec + ".2: move it offline too, to another place than the first.\n" +
		"The two together replace the root if this machine is lost (nfltr org rotate); one of them and the root replace the other (nfltr org recovery-key). Whoever holds two of the three has the organisation.\n" +
		"This machine keeps it running as its service (nfltr daemon status). Next: nfltr machines add <name> adds a machine.\n" +
		"When both recovery keys are in a safe place off this machine, run nfltr org init and say so. nfltr status and the dashboard remind you until then.\n"
	if installs != 1 {
		t.Fatalf("init installed the daemon %d times, want 1 (no foreground issuer in a terminal)", installs)
	}
	if out != want || errs != "" {
		t.Fatalf("init printed\n%s%s\nwant\n%s", out, errs, want)
	}
	checkPlainWords(t, "nfltr org init", out)
	// The checkpoint: the issuer carries the root's first checkpoint, and
	// this machine is the member log's admin, whose daemon renews it.
	cp, err := orglog.ParseCheckpoint(h.memberCheckpoint(t))
	if err != nil {
		t.Fatalf("the first checkpoint: %v", err)
	}
	if st := h.memberState(t); cp.By != st.Root {
		t.Fatalf("the first checkpoint is signed by %s, not the root %s", cp.By, st.Root)
	} else if len(st.Admins) != 1 || adminName(st) != "home-server" {
		t.Fatalf("the log's admins %v, want this machine (home-server)", st.Admins)
	}
}

func adminName(st *orglog.State) string {
	for _, a := range st.Admins {
		return a.Machine
	}
	return ""
}

// A service manager that refuses (no user session, an unsupported OS) leaves
// the organisation made, says why, and names nfltr daemon install.
func TestInitSaysWhenTheDaemonIsNotInstalled(t *testing.T) {
	h := newHarness(t)
	h.setNow(time.Now())
	box := newMemBox()
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	h.env.self = func() (string, error) { return "laptop", nil }
	h.env.daemon = func(io.Writer) error { return errors.New("launchctl bootstrap: no GUI session") }
	code, out, errs := h.run("", "init", "--groups", "ops", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	if code != 0 || !strings.Contains(out, "Next: nfltr daemon install keeps the organisation running") ||
		!strings.Contains(errs, "The organisation is not kept running yet: launchctl bootstrap: no GUI session") {
		t.Fatalf("init: exit %d\n%s%s", code, out, errs)
	}
}

// A machine that did not join (no relay account) installs no daemon: it
// would serve nothing.
func TestInitWithoutARelayAccountInstallsNoDaemon(t *testing.T) {
	h := newHarness(t)
	h.env.self = func() (string, error) { return "", os.ErrNotExist }
	h.env.daemon = func(io.Writer) error {
		t.Fatal("init installed the daemon on a machine outside its organisation")
		return nil
	}
	if code, _, errs := h.run("", "init", "--groups", "ops", "--recovery-out", filepath.Join(h.tmp, "recovery.key")); code != 0 {
		t.Fatalf("init: exit %d\n%s", code, errs)
	}
}

// initMadeNothing fails t when init left a root, issuer or recovery
// key behind (a refusal comes before any change).
func initMadeNothing(t *testing.T, h *harness, recovery string) {
	t.Helper()
	for _, p := range []string{recovery, filepath.Join(h.env.dir, "log.jsonl"), filepath.Join(h.env.dir, "issuer.key")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("the refused init left %s: %v", p, err)
		}
	}
}

// nfltr org init on a machine that is in an organisation already refuses
// before it makes anything (it made a second root and
// issuer, bound the relay account to them, then could not join).
func TestInitRefusesMemberMachine(t *testing.T) {
	h := newHarness(t)
	h.env.self = func() (string, error) { return "box", nil }
	if err := os.MkdirAll(filepath.Join(h.env.dir, "machine"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.env.dir, "machine", orgmachine.CertFile), []byte("cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := filepath.Join(h.tmp, "recovery.key")
	code, out, errs := h.run("", "init", "--recovery-out", rec)
	if code != 1 || !strings.Contains(errs, "in an organisation already") || !strings.Contains(errs, "nfltr org status") || !strings.Contains(errs, "nothing was made") {
		t.Fatalf("init on a member machine: exit %d, want 1 naming nfltr org status\n%s%s", code, out, errs)
	}
	initMadeNothing(t, h, rec)
}

// nfltr org init on a machine with a relay certificate whose organisation
// relay it cannot reach refuses before it makes anything (before:
// the organisation was made and this machine left out of it).
func TestInitRefusesUnreachableRelayBeforeChange(t *testing.T) {
	h := newHarness(t)
	h.env.self = func() (string, error) { return "laptop", nil }
	h.env.mailbox = func() (orgenrol.Mailbox, error) {
		return nil, errors.New("no relay account: enrol this machine: nfltr login")
	}
	rec := filepath.Join(h.tmp, "recovery.key")
	code, out, errs := h.run("", "init", "--recovery-out", rec)
	if code != 1 || !strings.Contains(errs, "no relay account: enrol this machine: nfltr login") || !strings.Contains(errs, "nothing was made") {
		t.Fatalf("init with an unreachable relay: exit %d, want 1 naming the fix\n%s%s", code, out, errs)
	}
	initMadeNothing(t, h, rec)
}

// nfltr org init with no terminal (the file root's passphrase is read
// there) names the way out and leaves no org directory (a misuse audit
// found it named none and left org/lock behind).
func TestInitWithNoTerminalNamesTheWayOutAndLeavesNothing(t *testing.T) {
	h := newHarness(t)
	ttyName = filepath.Join(h.tmp, "no-tty")
	t.Cleanup(func() { ttyName = defaultTTYName })
	h.env.roots[orgpki.RootFile] = fileRoot{dir: h.env.dir, passphrase: ttyPassphrase(io.Discard)}
	rec := filepath.Join(h.tmp, "recovery.key")
	code, out, errs := h.run("", "init", "--recovery-out", rec)
	if code != 1 || !strings.Contains(errs, "run it at a terminal: nfltr org init") || !strings.Contains(errs, "nothing was made") {
		t.Fatalf("init with no terminal: exit %d, want 1 naming nfltr org init at a terminal\n%s%s", code, out, errs)
	}
	initMadeNothing(t, h, rec)
	if _, err := os.Stat(h.env.dir); !os.IsNotExist(err) {
		t.Fatalf("the refused init left %s: %v", h.env.dir, err)
	}
}

// nfltr join with no terminal (the code or invite is read there with no
// --code-file) names the flag that gives it, and changes nothing
// (it said only "none is attached: open /dev/tty").
func TestJoinWithNoTerminalNamesCodeFile(t *testing.T) {
	h := newHarness(t)
	ttyName = filepath.Join(h.tmp, "no-tty")
	t.Cleanup(func() { ttyName = defaultTTYName })
	h.env.prompt = defaultEnv().prompt // what nfltr join runs (it said "the invite" of a relay code too)
	code, out, errs := join(h.env, "")
	if code != 1 || !strings.Contains(errs, "the code or invite is read from a terminal") || !strings.Contains(errs, "nfltr join --code-file FILE") || !strings.Contains(errs, "nothing was changed") {
		t.Fatalf("join with no terminal: exit %d, want 1 naming the code or invite and --code-file\n%s%s", code, out, errs)
	}
	if _, err := os.Stat(filepath.Join(h.env.dir, "machine")); !os.IsNotExist(err) {
		t.Fatalf("the refused join left a machine directory: %v", err)
	}
}

// nfltr join whose code file is gone: a machine in an organisation keeps
// its enrolment and the join ends well (a pod that starts again once its
// code's Secret was deleted); a machine in none is told how to get a code.
func TestJoinWithItsCodeFileGone(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	gone := filepath.Join(h.tmp, "code")
	code, out, errs := join(h.env, "", "--code-file", gone)
	if code != 1 || !strings.Contains(errs, gone+" does not exist") || !strings.Contains(errs, "nfltr machines add NAME") || !strings.Contains(errs, "nothing was changed") {
		t.Fatalf("join on a machine in no organisation: exit %d, want 1 naming nfltr machines add\n%s%s", code, out, errs)
	}
	dir := filepath.Join(h.env.dir, "machine")
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the refused join left a machine directory: %v", err)
	}
	orgmachinetest.New(t, h.clock()).Enrol(t, dir, "web", h.clock(), "web")
	code, out, errs = join(h.env, "", "--code-file", gone)
	if code != 0 || !strings.Contains(out, "already as web and stays in it. Next: nfltr up") {
		t.Fatalf("join on an enrolled machine: exit %d, want 0 and its enrolment kept\n%s%s", code, out, errs)
	}
	if _, err := orgmachine.Open(dir); err != nil {
		t.Fatalf("the enrolment did not stay: %v", err)
	}
}

// nfltr org init in a relay account that holds an organisation already
// refuses before it makes anything: the relay keeps one
// organisation's status per account, so it would never refuse a machine
// the second organisation revokes. The refusal says
// why and names the next command; an account with none goes on.
func TestInitRefusesSecondOrganisationInAccount(t *testing.T) {
	h := newHarness(t)
	h.env.self = func() (string, error) { return "guest-1", nil }
	bound := "o-cust"
	h.env.relay = func() (relayAPI, error) {
		return relayFunc(func(method, path string, out any) error {
			if method != http.MethodGet || path != orgBindPath {
				return errors.New("unexpected " + method + " " + path)
			}
			b, _ := json.Marshal(map[string]string{"account": "admin", "org_id": bound})
			return json.Unmarshal(b, out)
		}), nil
	}
	rec := filepath.Join(h.tmp, "recovery.key")
	code, out, errs := h.run("", "init", "--recovery-out", rec)
	for _, want := range []string{"relay account admin has organisation o-cust", "one organisation per account", "revokes", "own relay account", "nfltr logout", "nfltr login", "nfltr org init", "nothing was made"} {
		if code != 1 || !strings.Contains(errs, want) {
			t.Fatalf("init in an account with an organisation: exit %d, want 1 saying %q\n%s%s", code, want, out, errs)
		}
	}
	initMadeNothing(t, h, rec)
	if _, err := os.Stat(h.env.dir); !os.IsNotExist(err) {
		t.Fatalf("the refused init left %s: %v", h.env.dir, err)
	}
	bound = ""
	if _, err := os.Stat(rec); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if _, out, errs := h.run("", "init", "--recovery-out", rec); strings.Contains(errs, "one organisation per account") || !fileExists(rec) {
		t.Fatalf("init in an account with no organisation refused or made nothing\n%s%s", out, errs)
	}
}
