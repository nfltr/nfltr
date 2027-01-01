// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/appenrol/idptest"
)

// The out-of-the-box journey, seamless and secure: every command a person
// types is counted, and the only hand steps allowed are a person confirming
// identity or holding a secret (journeyAllowed). Each story first tries the command path a
// person should need; when a command fails, the story applies the remedy
// the docs give today, counts it as an EXTRA step and goes on. A story
// with any extra step fails, listing them.
//
// Against the released nfltr-relay (nfltrtestbin.Relay) on loopback, each
// machine a temp HOME and NFLTR_CONFIG; agents are this tree's nfltr.
// It runs only with NFLTR_JOURNEY=1: make test-journey, its own job of
// make ci (not twice, in make test as well).
//
// The harness plays what is no person's step (each logged as "harness"):
// the relay operator's code for a machine (the released relay mints a
// relay code for its admin's account by nfltr-relay machines code, where
// the hosted relay's machines add carries it), the service manager
// (scripts/lib/fake-service-manager.sh as launchctl/systemctl), the browser
// at an IdP (idptest, a fake open/xdg-open that follows the redirect) and a
// terminal for passphrases (script(1)).

// journeyAllowed are the hand steps a journey may have, each with why it
// cannot go: a person confirming identity or holding a secret.
var journeyAllowed = map[string]string{
	"sign-in":    "the person proves who they are (browser sign-in at the IdP; nfltr login)",
	"passphrase": "the root key's passphrase is a secret only the person holds (root unlock)",
	"touch-id":   "the person confirms a root signature with Touch ID (or the login password) on the Mac whose Secure Enclave holds the root",
	"machine":    "one code per new machine, carried by the person: possession proves the new machine is theirs",
	"invite":     "an invite is sent to a named person: the inviter vouches for who joins",
	"approve":    "a grant is approved per request by a person who may approve it",
	"recovery":   "the recovery keys are moved offline by the person, who says so once: only they can hold them safely",
	"confirm":    "the person agrees to replace their organisation of one: it is theirs to give up",
}

// journeyGoal are the commands the person came to run (the journey's
// purpose, not overhead): publish a service, reach it, end a grant.
const journeyGoal = "goal"

type journeyStep struct {
	kind, machine, line, note string
}

type journey struct {
	t       *testing.T
	r       *relay
	fake    string // PATH dir: fake service manager and browser
	steps   []journeyStep
	daemons []string // fake-daemon.pid files
	// touchID: a Mac whose root is in its Secure Enclave (the test
	// binary's fake, NFLTR_TEST_FAKE_ENCLAVE=1): no passphrase is typed,
	// each approval is a touch-id step.
	touchID bool
	boxes   *boxes // the machines are containers (journey_box_test.go); nil: homes on this host
}

type journeyMachine struct {
	name, home, config, account string
	bin                         string // the nfltr it runs, "": this tree's
}

// newJourney is a journey on a relay of its own, relayEnv its operator's
// settings.
func newJourney(t *testing.T, relayEnv ...string) *journey {
	t.Helper()
	if os.Getenv("NFLTR_JOURNEY") != "1" {
		t.Skip("the out-of-the-box journey runs with NFLTR_JOURNEY=1 (make test-journey)")
	}
	if runtime.GOOS == "windows" {
		t.Skip("script(1) and the fake service manager are Unix")
	}
	return journeyOn(t, startRelay(t, relayEnv...))
}

// journeyOn is a journey on relay r (journey's harness, no skip for
// NFLTR_JOURNEY: a test that is no journey story uses its steps).
func journeyOn(t *testing.T, r *relay) *journey {
	t.Helper()
	if _, err := exec.LookPath("script"); err != nil {
		t.Skip("no script(1): the passphrases need a terminal")
	}
	j := &journey{t: t, r: r, fake: t.TempDir()}
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{"launchctl", "systemctl", "loginctl"} {
		if err := os.Symlink(filepath.Join(root, "scripts", "lib", "fake-service-manager.sh"), filepath.Join(j.fake, b)); err != nil {
			t.Fatal(err)
		}
	}
	// The browser: follows the IdP's redirect to nfltr's loopback callback.
	browser := "#!/bin/sh\n(curl -s -o /dev/null -L \"$1\" >/dev/null 2>&1 &)\n"
	for _, b := range []string{"open", "xdg-open"} {
		if err := os.WriteFile(filepath.Join(j.fake, b), []byte(browser), 0o700); err != nil { // #nosec G306 -- the test's own script
			t.Fatal(err)
		}
	}
	t.Cleanup(j.stopDaemons)
	t.Cleanup(j.report)
	return j
}

// machine is a new machine: a HOME of its own, nothing enrolled.
func (j *journey) machine(name, account string) *journeyMachine {
	if j.boxes != nil {
		return j.boxes.machine(j.t, name)
	}
	home := filepath.Join(j.t.TempDir(), name)
	if err := os.MkdirAll(filepath.Join(home, ".config", "nfltr"), 0o700); err != nil {
		j.t.Fatal(err)
	}
	m := &journeyMachine{name: name, home: home, config: filepath.Join(home, ".config", "nfltr", "nfltr.json"), account: account}
	j.daemons = append(j.daemons, filepath.Join(filepath.Dir(m.config), "fake-daemon.pid"))
	return m
}

func (j *journey) stopDaemons() {
	for _, f := range j.daemons {
		b, err := os.ReadFile(f) // #nosec G304 -- the test's own file
		if err != nil {
			continue
		}
		if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
			if p, err := os.FindProcess(pid); err == nil {
				_ = p.Kill()
			}
		}
	}
}

// cmd is nfltr args on m (pty: under script(1), stdin its terminal).
func (j *journey) cmd(m *journeyMachine, stdin string, pty bool, args ...string) *exec.Cmd {
	bin := cmp.Or(m.bin, j.r.bin)
	argv := append([]string{bin}, args...)
	if pty {
		if runtime.GOOS == "linux" {
			q := make([]string, len(argv))
			for i, a := range argv {
				q[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
			}
			argv = []string{"script", "-qec", strings.Join(q, " "), "/dev/null"}
		} else {
			argv = append([]string{"script", "-q", "/dev/null"}, argv...)
		}
	}
	if j.boxes != nil {
		c := j.boxes.cmd(m, argv...)
		c.Stdin = strings.NewReader(stdin)
		return c
	}
	c := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- the test's own binary and arguments
	c.Env = j.r.env("NFLTR_CONFIG="+m.config, "HOME="+m.home, "NFLTR_PROXY_URL=https://"+j.r.httpAddr(),
		"PATH="+j.fake+string(os.PathListSeparator)+filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"), "TERM=dumb")
	if j.touchID {
		c.Env = append(c.Env, "NFLTR_TEST_FAKE_ENCLAVE=1")
	} else {
		// No Enclave, also when the run's own env asks every nfltr for the
		// fake (=1): not 1, the fake has none; still set, so a real-Enclave
		// build refuses.
		c.Env = append(c.Env, "NFLTR_TEST_FAKE_ENCLAVE=0")
	}
	c.Stdin = strings.NewReader(stdin)
	return c
}

// record notes a step (kind: a journeyAllowed key, journeyGoal, "extra" or
// "harness") and logs it.
func (j *journey) record(kind string, m *journeyMachine, line, note string) {
	name := "-"
	if m != nil {
		name = m.name
	}
	j.steps = append(j.steps, journeyStep{kind, name, line, note})
	j.t.Logf("[%s] %s$ %s %s", kind, name, line, note)
}

// run records and runs a typed command; it returns its output.
func (j *journey) run(kind string, m *journeyMachine, stdin string, pty bool, args ...string) (string, error) {
	j.t.Helper()
	j.record(kind, m, "nfltr "+strings.Join(args, " "), "")
	out, err := j.cmd(m, stdin, pty, args...).CombinedOutput()
	j.touches(m, out)
	if err != nil {
		j.t.Logf("  -> %v\n%s", err, tail(string(out), 15))
	}
	return string(out), err
}

// runTyped is run at a terminal whose input is typed: its end held back
// (heldReader), so script(1)'s end-of-file (^D) cannot come before a line
// is read at a prompt.
func (j *journey) runTyped(kind string, m *journeyMachine, typed string, args ...string) (string, error) {
	j.t.Helper()
	j.record(kind, m, "nfltr "+strings.Join(args, " "), "")
	c := j.cmd(m, "", true, args...)
	c.Stdin = &heldReader{hold: 5 * time.Second, r: strings.NewReader(typed)}
	out, err := c.CombinedOutput()
	j.touches(m, out)
	if err != nil {
		j.t.Logf("  -> %v\n%s", err, tail(string(out), 15))
	}
	return string(out), err
}

// touches records each Touch ID a command's output shows (the fake
// Enclave's lines).
func (j *journey) touches(m *journeyMachine, out []byte) {
	for _, l := range strings.Split(string(out), "\n") {
		if _, r, ok := strings.Cut(strings.TrimSpace(l), "fake Secure Enclave: approved: "); ok {
			j.record("touch-id", m, "(Touch ID: "+r+")", "")
		}
	}
}

// pass is a pty's input for n root passphrases: none where Touch ID
// approves (an asked passphrase then fails the command at its EOF).
func (j *journey) pass(n int) string {
	if j.touchID {
		return ""
	}
	return passphrases(n)
}

// extra records a remedy the docs give today as an EXTRA step and runs it.
func (j *journey) extra(why string, m *journeyMachine, stdin string, pty bool, args ...string) string {
	j.t.Helper()
	j.record("extra", m, "nfltr "+strings.Join(args, " "), "("+why+")")
	out, err := j.cmd(m, stdin, pty, args...).CombinedOutput()
	j.touches(m, out)
	if err != nil {
		j.t.Fatalf("the remedy failed too: %v\n%s", err, tail(string(out), 30))
	}
	return string(out)
}

// relayCode is the released relay's code for machine name in m's account
// (harness: the hosted relay's machines add or invite carries it).
func (j *journey) relayCode(m *journeyMachine) []byte {
	j.t.Helper()
	return j.relayCodeIn(m, m.account)
}

// relayCodeIn is relayCode for machine m in account ("": one of its own).
func (j *journey) relayCodeIn(m *journeyMachine, account string) []byte {
	j.t.Helper()
	args := []string{"machines", "code", "--data-dir", filepath.Join(j.r.dir, "relay"), "--name", m.name}
	if account != "" { // "": an account of its own
		args = append(args, "--account", account)
	}
	out, err := exec.Command(nfltrtestbin.Relay(j.t), args...).Output() // #nosec G204 -- the pinned relay
	if err != nil {
		j.t.Fatalf("nfltr-relay machines code %s: %v", m.name, err)
	}
	j.record("harness", nil, "nfltr-relay "+strings.Join(args[:2], " ")+" --name "+m.name+" --account "+account, "(the relay operator's code: the browser sign-in's stand-in)")
	return bytes.TrimSpace(out)
}

const journeyPass = "correct horse battery staple"

// passphrases is a pty's input for a new root passphrase (asked twice).
func passphrases(n int) string { return strings.Repeat(journeyPass+"\n", n) }

// login is the first nfltr login on m (allowed: sign-in) on a terminal,
// which makes an organisation of one when the account holds none (the
// passphrase: allowed). The released relay's login is by its operator's
// code (--relay --code-file): the hosted relay's browser sign-in.
func (j *journey) login(m *journeyMachine, makeOrg bool) {
	j.t.Helper()
	out := j.loggedIn(m, makeOrg)
	if !makeOrg {
		return
	}
	if _, err := os.Stat(recoveryKey(m)); err != nil {
		j.t.Fatalf("no recovery key at %s: %v", recoveryKey(m), err)
	}
	j.movedKeys(m, out)
	j.waitIssuer(m)
}

// loggedIn is login's first part, all of it that every release does alike:
// what the login printed.
func (j *journey) loggedIn(m *journeyMachine, makeOrg bool) string {
	j.t.Helper()
	code := filepath.Join(m.home, "relay.code")
	if err := os.WriteFile(code, j.relayCode(m), 0o600); err != nil {
		j.t.Fatal(err)
	}
	args := []string{"login", "--relay", "127.0.0.1:" + strconv.Itoa(j.r.port), "--proxy-url", "https://" + j.r.httpAddr(),
		"--cert-sha256", j.r.pin, "--code-file", code}
	if !makeOrg {
		args = append(args, "--no-org")
	}
	var out string
	var err error
	if makeOrg { // a terminal: the operator's code carries the machine's name, so only the passphrases are asked for
		out, err = j.runTyped("sign-in", m, j.pass(2)+"n\n", args...) // the keys stay for the tests that rotate
	} else {
		out, err = j.run("sign-in", m, j.pass(2), false, args...)
	}
	if err != nil {
		j.t.Fatalf("nfltr login on %s: %v\n%s", m.name, err, out)
	}
	if !makeOrg {
		return out
	}
	if !j.touchID {
		j.record("passphrase", m, "(the root's passphrase, new and again, at the login's prompt)", "")
	}
	if !strings.Contains(out, "Making your organisation of one") {
		j.t.Fatalf("nfltr login on %s made no organisation of one (a hand nfltr org init):\n%s", m.name, out)
	}
	return out
}

// recoveryKey is where a login or nfltr org init writes m's first recovery
// key; the second is beside it, ending in .2.
func recoveryKey(m *journeyMachine) string {
	return filepath.Join(m.home, "nfltr-recovery", "nfltr-recovery.key")
}

// movedKeys counts what the person does with the recovery keys that out, a
// login's or an init's output, asked about: moves both, and says so.
func (j *journey) movedKeys(m *journeyMachine, out string) {
	j.t.Helper()
	if !strings.Contains(out, "Are both recovery keys in a safe place off this machine?") {
		j.t.Fatalf("%s was not asked whether its recovery keys are safe:\n%s", m.name, out)
	}
	j.record("recovery", m, "(move both files of "+filepath.Dir(recoveryKey(m))+" offline)", "")
	j.record("recovery", m, "(say that both are safe, at the prompt)", "")
}

// joinFirst is nfltr join on m with the relay's first code (the operator's
// admin-enrol-code, as nfltr-relay serve tells), at a terminal: the person
// types m's name at the prompt, then the organisation of one is made.
// A relay that takes no name chosen at enrolment (the pinned release,
// v2.1.112) names it admin and nfltr says so: m is admin then.
func (j *journey) joinFirst(m *journeyMachine) {
	j.t.Helper()
	dir := filepath.Join(j.r.dir, "relay")
	rc, err := exec.Command(nfltrtestbin.Relay(j.t), "machines", "code", "--data-dir", dir, "--code-file", filepath.Join(dir, "admin-enrol-code")).Output() // #nosec G204 -- the pinned relay
	if err != nil {
		j.t.Fatalf("nfltr-relay machines code --code-file admin-enrol-code: %v", err)
	}
	j.record("harness", nil, "nfltr-relay machines code --code-file admin-enrol-code", "(the relay operator's first code, as nfltr-relay serve tells)")
	code := filepath.Join(m.home, "relay.code")
	if err := os.WriteFile(code, bytes.TrimSpace(rc), 0o600); err != nil {
		j.t.Fatal(err)
	}
	out, err := j.runTyped("machine", m, m.name+"\n"+j.pass(2)+"n\n", "join", "--code-file", code)
	if err != nil || !strings.Contains(out, "Name of this machine at relay") {
		j.t.Fatalf("nfltr join with the relay's first code on %s: %v, want the name asked\n%s", m.name, err, out)
	}
	switch {
	case strings.Contains(out, "("+m.name+")"):
	case strings.Contains(out, "The relay named this machine admin, not "+m.name):
		j.t.Logf("the relay (%s) takes no name chosen at enrolment: the first machine is admin", nfltrtestbin.Relay(j.t))
		m.name = "admin"
	default:
		j.t.Fatalf("nfltr join on %s: enrolled under no name it chose, and nfltr did not say so\n%s", m.name, out)
	}
	if !j.touchID {
		j.record("passphrase", m, "(the root's passphrase, new and again, at the join's prompt)", "")
	}
	if !strings.Contains(out, "Making your organisation of one") {
		j.t.Fatalf("nfltr join on %s made no organisation of one\n%s", m.name, out)
	}
	j.movedKeys(m, out)
	j.waitIssuer(m)
}

// waitIssuer waits until m's service (the fake service manager's nfltr up)
// serves the organisation's issuer.
func (j *journey) waitIssuer(m *journeyMachine) {
	j.t.Helper()
	var out []byte
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		out, _ = j.cmd(m, "", false, "org", "status").CombinedOutput()
		if bytes.Contains(out, []byte("served: yes")) {
			return
		}
	}
	j.t.Fatalf("%s's issuer is not served:\n%s\ndaemon: %s", m.name, out, tail(readFile(filepath.Join(filepath.Dir(m.config), "daemon.log")), 30))
}

// addMachine is nfltr machines add NAME on the issuer's machine and nfltr
// join with that code pasted at its prompt on the new machine (as add
// says): one allowed step, the code carried by the person. The join
// installs the service that renews the machine's certificates (the fake
// service manager): no nfltr daemon install by hand.
func (j *journey) addMachine(issuer, m *journeyMachine) {
	j.t.Helper()
	out, err := j.run("machine", m, j.machineCode(issuer, m, m.account, true)+"\n", true, "join")
	if err != nil || !strings.Contains(out, "installed now") {
		j.t.Fatalf("nfltr join on %s: %v, want its service installed\n%s", m.name, err, out)
	}
}

// machineCode is nfltr machines add NAME's code on the issuer's machine
// (allowed: machine) for m, with (withRelay) the released relay's code in
// account (harness, as TestJoinTypoEnrolsNothing) where the hosted relay's
// machines add carries it.
func (j *journey) machineCode(issuer, m *journeyMachine, account string, withRelay bool) string {
	j.t.Helper()
	out, err := j.run("machine", issuer, "", false, "machines", "add", m.name)
	if err != nil {
		j.t.Fatalf("nfltr machines add %s: %v\n%s", m.name, err, out)
	}
	return j.carriedCode(out, m, account, withRelay)
}

// carriedCode is the code nfltr machines add printed in out, as
// machineCode's.
func (j *journey) carriedCode(out string, m *journeyMachine, account string, withRelay bool) string {
	j.t.Helper()
	code := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(orgcli.MachineCodePrefix) + `\S+$`).FindString(out)
	mc, perr := orgcli.ParseMachineCode([]byte(code))
	if perr != nil || mc.Join == nil {
		j.t.Fatalf("nfltr machines add %s: %v\n%s", m.name, perr, out)
	}
	if mc.Code == "" && withRelay {
		rc := j.relayCodeIn(m, account)
		mc.Code = string(rc)
		if rm, err := orgcli.ParseMachineCode(rc); err == nil {
			mc.Code, mc.Relay, mc.Proxy, mc.Pin = rm.Code, rm.Relay, rm.Proxy, rm.Pin
		}
	}
	return orgcli.FormatMachineCode(mc)
}

// serve publishes svc on m (kind: a goal step, or an extra one), forwarding
// to an echo service.
func (j *journey) serve(m *journeyMachine, svc, kind, note string, extra ...string) *proc {
	j.t.Helper()
	backend := serve(j.t, echo)
	args := append([]string{"serve", svc, "--forward", "127.0.0.1:" + strconv.Itoa(backend.port())}, extra...)
	j.record(kind, m, "nfltr "+strings.Join(args, " "), note)
	p := startProc(j.t, "serve "+m.name+"/"+svc, j.cmd(m, "", false, args...))
	time.Sleep(2 * time.Second) // registration; pipe retries below
	return p
}

// pipe is nfltr pipe target from m (a goal step, recorded once): "" when
// the echo came back, else why not. It retries for a while (a service just
// published, a rule just taken).
func (j *journey) pipe(m *journeyMachine, target string, record bool, args ...string) string {
	j.t.Helper()
	argv := append([]string{"pipe", target}, args...)
	if record {
		j.record(journeyGoal, m, "nfltr "+strings.Join(argv, " "), "")
	}
	var why string
	for deadline := stalltest.NewDeadline(20 * time.Second); ; time.Sleep(time.Second) {
		c := j.cmd(m, "hello journey", false, append(argv, "--open-timeout", "5s")...)
		var stdout, stderr bytes.Buffer
		c.Stdout, c.Stderr = &stdout, &stderr
		err := c.Run()
		if err == nil && stdout.String() == "hello journey" {
			return ""
		}
		why = fmt.Sprintf("%v: %q %s", err, stdout.String(), tail(stderr.String(), 5))
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 10 || deadline.Passed() { // 10: refused by the rules, final
			break
		}
	}
	j.t.Logf("  pipe %s from %s: %s", target, m.name, why)
	return why
}

// onePersonHand are the hand steps of onePerson. The same way took 15 before
// v2.1.145 (nothing asked about the recovery keys, and the first rule ended
// by a command, a yes and a passphrase of its own), and 17 from the
// dashboard, whose command made no organisation. It only goes down.
const onePersonHand = 14

// onePerson is the whole way of somebody who came alone: from nothing to a
// service on a second machine by name, both machines in the relay's list
// and the organisation's, and a second person who may use that service and
// nothing else, with nothing migrated, renamed or enrolled again.
func onePerson(t *testing.T) {
	idp := idptest.New("ana@example.com")
	t.Cleanup(idp.Close)
	if os.Getenv("NFLTR_JOURNEY") != "1" {
		t.Skip("the out-of-the-box journey runs with NFLTR_JOURNEY=1 (make test-journey)")
	}
	r := newRelay(t, []string{"SECURITY_SIGN_IN_ISSUER=" + idp.URL, "SECURITY_SIGN_IN_CLIENT_ID=nfltr"})
	r.firstFree = true // home is the relay's admin machine: its codes and invites carry the relay's
	r.start(t)
	j := journeyOn(t, r)
	home, box, ana := j.machine("home", ""), j.machine("box", "home"), j.machine("ana-laptop", "home")

	j.joinFirst(home)
	orgID := func() string {
		out, _ := j.cmd(home, "", false, "org", "status", "--json").CombinedOutput()
		id := regexp.MustCompile(`"id":"(o-[a-z0-9]+)"`).FindSubmatch(out)
		if id == nil {
			t.Fatalf("nfltr org status --json names no organisation:\n%s", out)
		}
		return string(id[1])
	}
	alone := orgID()
	// Until the keys are safe nfltr status says so; a yes with a file still
	// here is not taken; once both are gone it is, with no passphrase.
	status := func() string { out, _ := j.cmd(home, "", false, "status").CombinedOutput(); return string(out) }
	const reminder = "Reminder: your organisation's two recovery keys"
	if out := status(); !strings.Contains(out, reminder) {
		t.Fatalf("nfltr status does not say the recovery keys are not safe yet:\n%s", out)
	}
	safe := func() string {
		c := j.cmd(home, "", true, "org", "init")
		c.Stdin = &heldReader{hold: 5 * time.Second, r: strings.NewReader("y\n")}
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("nfltr org init again: %v\n%s", err, out)
		}
		return string(out)
	}
	if out := safe(); !strings.Contains(out, "Not yet: still on this machine") {
		t.Fatalf("a yes with both keys still here was taken:\n%s", out)
	}
	usb := t.TempDir()
	for _, k := range []string{recoveryKey(home), recoveryKey(home) + ".2"} {
		if err := os.Rename(k, filepath.Join(usb, filepath.Base(k))); err != nil {
			t.Fatal(err)
		}
	}
	if out := safe(); !strings.Contains(out, "Noted: both recovery keys are safe") {
		t.Fatalf("a yes with both keys moved was not taken:\n%s", out)
	}
	if out := status(); strings.Contains(out, reminder) {
		t.Fatalf("nfltr status goes on after the yes:\n%s", out)
	}

	j.addMachine(home, box) // (a)
	j.serve(box, "pg", journeyGoal, "")
	if why := j.pipe(home, "box/pg", true); why != "" {
		t.Fatalf("home does not reach box/pg: %s", why)
	}
	// (b): what the dashboard's Machines and Organisation read.
	list, err := exec.Command(nfltrtestbin.Relay(t), "machines", "list", "--data-dir", filepath.Join(r.dir, "relay")).CombinedOutput() // #nosec G204 -- the pinned relay
	org, _ := j.cmd(home, "", false, "org", "status").CombinedOutput()
	for _, m := range []string{"home", "box"} {
		if err != nil || !regexp.MustCompile(`(?m)\b`+m+`\b`).Match(list) || !regexp.MustCompile(`(?m)^  `+m+` +person owner .* live$`).Match(org) {
			t.Fatalf("%s is not in the relay's list or the organisation's: %v\n%s\n%s", m, err, list, org)
		}
	}

	said, err := j.runTyped("invite", home, "y\n"+journeyPass+"\n", "people", "invite", "ana@example.com", "--allow", "box/pg") // (c)
	if err != nil {
		t.Fatalf("nfltr people invite: %v\n%s", err, said)
	}
	j.record("confirm", home, "(end the rule that lets everyone use everything)", "")
	j.record("passphrase", home, "(the root's passphrase)", "")
	invite := regexp.MustCompile(`(?m)^invite .*$`).FindString(strings.ReplaceAll(said, "\r", ""))
	if invite == "" {
		t.Fatalf("no invite:\n%s", said)
	}
	out, err := j.runTyped("sign-in", ana, invite+"\n", "login", "--join", "-")
	if err != nil || !strings.Contains(out, "as ana@example.com") {
		t.Fatalf("ana's join: %v\n%s", err, out)
	}
	j.record("invite", ana, "(the invite, pasted)", "")
	if why := j.pipe(ana, "box/pg", true); why != "" {
		t.Fatalf("ana does not reach box/pg: %s", why)
	}
	if now := orgID(); now != alone {
		t.Errorf("the team is another organisation than the one person's: %s, was %s", now, alone)
	}
	hand := 0
	for _, s := range j.steps {
		if s.kind != "harness" && s.kind != "refused" {
			hand++
		}
	}
	t.Logf("ONE PERSON to a team: %d hand steps", hand)
	if hand != onePersonHand {
		t.Errorf("%d hand steps, want %d: a way that needs fewer lowers the number, none raises it", hand, onePersonHand)
	}
}

// report prints the story's steps by kind and fails it on any extra.
func (j *journey) report() {
	counts := map[string]int{}
	var extras []string
	for _, s := range j.steps {
		counts[s.kind]++
		if s.kind == "extra" {
			extras = append(extras, fmt.Sprintf("%s$ %s %s", s.machine, s.line, s.note))
		}
	}
	j.t.Logf("hand steps: %d allowed (%v), %d goal, %d extra; harness %d", len(j.steps)-counts[journeyGoal]-counts["extra"]-counts["harness"]-counts["refused"],
		counts, counts[journeyGoal], counts["extra"], counts["harness"])
	if len(extras) > 0 {
		j.t.Errorf("EXTRA hand steps (no identity confirmed, no secret held):\n  %s", strings.Join(extras, "\n  "))
	}
}

// reach is the goal: serve svc on server, pipe to it from client; each
// failure applies the next remedy the docs give today as an extra step:
// serve --e2ee, then nfltr access allow WHO server/svc on the root's
// machine (its passphrase).
func (j *journey) reach(root, server, client *journeyMachine, svc, who string) {
	j.t.Helper()
	target := server.name + "/" + svc
	sp := j.serve(server, svc, journeyGoal, "")
	why := j.pipe(client, target, true)
	if why == "" {
		return
	}
	if strings.Contains(why, "E2EE") || strings.Contains(why, "e2ee") || strings.Contains(why, "organisation") {
		sp.kill()
		j.serve(server, svc, "extra", "(a plain service: an enrolled machine's pipe is end to end and refuses it)", "--e2ee")
		if why = j.pipe(client, target, false); why == "" {
			return
		}
	}
	j.extra("an organisation admits nothing without a rule", root, j.pass(1), true, "access", "allow", who, target)
	if why = j.pipe(client, target, false); why != "" {
		j.t.Fatalf("%s still unreachable from %s after the remedies: %s", target, client.name, why)
	}
}

// refused runs a foot-gun's order on m with no terminal (not a hand step
// of the journey): it must exit non-zero, say nothing changed and name
// fix, the command that gets the person out.
func (j *journey) refused(m *journeyMachine, fix string, args ...string) {
	j.t.Helper()
	j.record("refused", m, "nfltr "+strings.Join(args, " "), "")
	out, err := j.cmd(m, "", false, args...).CombinedOutput()
	if err == nil || !strings.Contains(string(out), fix) || !regexp.MustCompile(`nothing was (made|revoked|removed|changed)`).Match(out) {
		j.t.Fatalf("nfltr %s on %s: %v, want a refusal before any change naming %q:\n%s", strings.Join(args, " "), m.name, err, fix, out)
	}
}

// TestJourney is the out-of-the-box journey, one subtest per story.
func TestJourney(t *testing.T) {
	// mac (macOS only): the individual's story on a Mac, whose root is in
	// its Secure Enclave: Touch ID approves the root's signatures and no
	// passphrase is ever typed, also not per rule change.
	t.Run("mac", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS != "darwin" {
			t.Skip("macOS only: the Secure Enclave root")
		}
		j := newJourney(t)
		j.touchID = true
		laptop, box := j.machine("laptop", "admin"), j.machine("box", "admin")
		j.login(laptop, true)
		j.addMachine(laptop, box)
		j.reach(laptop, box, laptop, "svc", "all")
		touches := 0
		for _, s := range j.steps {
			if s.kind == "passphrase" {
				t.Errorf("a passphrase step on a Mac: %s %s", s.machine, s.line)
			}
			if s.kind == "touch-id" {
				touches++
			}
		}
		if touches == 0 {
			t.Error("no Touch ID approved the root's signatures: the root is not in the Secure Enclave")
		}
		// The root's kind changes only by rotate's --root: out of the
		// Enclave onto a file root (its passphrase, new and again, then
		// once for the rotation's signatures), and back.
		recovery := recoveryKey(laptop)
		out, err := j.run("passphrase", laptop, passphrases(3), true, "org", "rotate", "--recovery-key-file", recovery, "--root", "file")
		if err != nil || !strings.Contains(out, "a file that can be copied off this machine") || !strings.Contains(out, "Next: back up ") || !strings.Contains(out, "(file ") {
			t.Fatalf("nfltr org rotate --root file: %v\n%s", err, out)
		}
		out, err = j.run("touch-id", laptop, "", true, "org", "rotate", "--recovery-key-file", recovery, "--root", "secure-enclave")
		if err != nil || !strings.Contains(out, "(secure-enclave ") || !strings.Contains(out, "Next: nfltr org status") {
			t.Fatalf("nfltr org rotate --root secure-enclave: %v\n%s", err, out)
		}
		j.waitIssuer(laptop)
		// The guide's claim: after a rotate the service is reached again
		// within seconds (the relay takes the rotated root's status).
		target := box.name + "/svc"
		for deadline := stalltest.NewDeadline(30 * time.Second); ; time.Sleep(time.Second) {
			why := j.pipe(laptop, target, false)
			if why == "" {
				break
			}
			if deadline.Passed() {
				t.Fatalf("%s unreachable from %s 30 s after the rotations: %s", target, laptop.name, why)
			}
		}
	})
	t.Run("first", func(t *testing.T) {
		t.Parallel()
		// The relay's first machine (its operator's first code) names
		// itself at nfltr join's prompt and is reached by that name: no
		// admin/... unless the person typed admin.
		if os.Getenv("NFLTR_JOURNEY") != "1" {
			t.Skip("the out-of-the-box journey runs with NFLTR_JOURNEY=1 (make test-journey)")
		}
		r := newRelay(t, nil)
		r.firstFree = true
		r.start(t)
		j := journeyOn(t, r)
		first := j.machine("ana-laptop", "")
		j.joinFirst(first)
		box := j.machine("box", first.name)
		j.addMachine(first, box)
		j.reach(first, first, box, "web", "all")
	})
	t.Run("individual", func(t *testing.T) {
		t.Parallel()
		j := newJourney(t)
		laptop, box := j.machine("laptop", "admin"), j.machine("box", "admin")
		j.login(laptop, true)
		j.addMachine(laptop, box)
		j.reach(laptop, box, laptop, "svc", "all")
	})
	t.Run("one-person", func(t *testing.T) { t.Parallel(); onePerson(t) })
	// inbox: box turns its inbox on (its nfltr up, the daemon join
	// started, follows it), laptop sends a file there, box lists it.
	t.Run("inbox", func(t *testing.T) {
		t.Parallel()
		j := newJourney(t)
		laptop, box := j.machine("laptop", "admin"), j.machine("box", "admin")
		j.login(laptop, true)
		j.addMachine(laptop, box)
		dir := filepath.Join(box.home, "inbox")
		if out, err := j.run(journeyGoal, box, "", false, "inbox", "on", "--dir", dir); err != nil {
			t.Fatalf("nfltr inbox on: %v\n%s", err, out)
		}
		file := writeFile(t, laptop.home, "report.txt", "Q3 numbers: 42\n")
		target := box.name + "/inbox"
		for deadline := stalltest.NewDeadline(30 * time.Second); !deadline.Passed(); time.Sleep(time.Second) { // the daemon's nfltr up: within 5 s
			if out, _ := j.cmd(laptop, "", false, "services").CombinedOutput(); strings.Contains(string(out), target) {
				break
			}
		}
		out, err := j.run(journeyGoal, laptop, "", false, "cp", file, target)
		if err != nil && strings.Contains(out, "e2ee_client_refused") {
			j.extra("an organisation admits nothing without a rule", laptop, j.pass(1), true, "access", "allow", "all", target)
			var b []byte // the same cp again: not counted twice
			b, err = j.cmd(laptop, "", false, "cp", file, target).CombinedOutput()
			out = string(b)
		}
		if err != nil {
			t.Fatalf("nfltr cp to %s: %v\n%s", target, err, out)
		}
		if got := readFile(filepath.Join(dir, "report.txt")); got != "Q3 numbers: 42\n" {
			t.Fatalf("report.txt landed as %q", got)
		}
		for deadline := stalltest.NewDeadline(10 * time.Second); !deadline.Passed(); time.Sleep(200 * time.Millisecond) { // the log line follows the sender's answer
			if out, _ := j.cmd(box, "", false, "inbox").CombinedOutput(); strings.Contains(string(out), "report.txt") && strings.Contains(string(out), "done") {
				break
			}
		}
		list, err := j.run(journeyGoal, box, "", false, "inbox")
		if err != nil || !strings.Contains(list, "report.txt") || !strings.Contains(list, "done") {
			t.Fatalf("nfltr inbox: %v\n%s", err, list)
		}
		t.Logf("nfltr inbox on %s:\n%s", box.name, list)
	})
	t.Run("organisation", func(t *testing.T) {
		t.Parallel()
		// The relay's operator names an IdP for its organisations' invitees
		// (nfltr.xyz: its accounts service); the owner's first login signs
		// it as the default sign-in rule (relay spec/orgidp).
		idp := idptest.New("ana@example.com")
		t.Cleanup(idp.Close)
		j := newJourney(t, "SECURITY_SIGN_IN_ISSUER="+idp.URL, "SECURITY_SIGN_IN_CLIENT_ID=nfltr")
		owner, server, member := j.machine("owner", "admin"), j.machine("server", "admin"), j.machine("ana", "admin")
		j.login(owner, true)
		j.addMachine(owner, server)
		j.reach(owner, server, owner, "svc", "all") // the owner's own service first
		invite := filepath.Join(owner.home, "ana.invite")
		said, err := j.run("invite", owner, passphrases(1), true, "people", "invite", "ana@example.com", "--out", invite)
		if err != nil {
			said = j.extra("an organisation of one has no sign-in rule (a relay that names no IdP, before the release that does): its IdP named by hand", owner, passphrases(1), true,
				"people", "invite", "ana@example.com", "--sign-in", idp.URL, "--client-id", "nfltr", "--out", invite)
		}
		b, err := os.ReadFile(invite) // #nosec G304 -- the test's own file
		if err != nil {
			t.Fatal(err)
		}
		var out string
		if r, ok := orgcli.InviteRelay(b); ok && r.Code == "" {
			// The owner's machine is not the relay's admin machine, so the
			// invite names the relay without a code, and its words say
			// the one command: ana's machine signs in at that relay by
			// its operator's code (harness: the hosted relay's browser
			// sign-in), then joins.
			if !strings.Contains(said, "nfltr login --join INVITE --code-file CODE") {
				t.Fatalf("the invite's words name no sign-in at its relay:\n%s", said)
			}
			mine, code := filepath.Join(member.home, "ana.invite"), filepath.Join(member.home, "relay.code")
			if err := os.WriteFile(mine, b, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(code, j.relayCode(member), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err = j.run("sign-in", member, "", false, "login", "--join", mine, "--code-file", code)
		} else {
			out, err = j.run("sign-in", member, string(b), false, "join", "--code-file", "-")
		}
		if err != nil && strings.Contains(out, "relay account") {
			j.extra("the invite carries no relay enrolment: a relay sign-in before the IdP's", member, string(j.relayCode(member)), false, "login", "--relay", "127.0.0.1:"+strconv.Itoa(j.r.port),
				"--proxy-url", "https://"+j.r.httpAddr(), "--cert-sha256", j.r.pin, "--no-org", "--code-file", "-")
			out, err = j.run("sign-in", member, string(b), false, "join", "--code-file", "-")
		}
		if err != nil {
			t.Fatalf("ana's nfltr join with the invite: %v\n%s", err, out)
		}
		if why := j.pipe(member, server.name+"/svc", true); why != "" {
			j.extra("a member is admitted by no rule", owner, passphrases(1), true, "access", "allow", "ana@example.com", server.name+"/svc")
			if why = j.pipe(member, server.name+"/svc", false); why != "" {
				t.Fatalf("ana cannot reach server/svc after the remedies: %s", why)
			}
		}
		// The owner sees the organisation's machines (gap 11: the command
		// a refusal that needs a machine name points at).
		out, _ = j.run("harness", owner, "", false, "org", "status")
		for _, re := range []string{`(?m)^  server +person owner .* live$`, `(?m)^  \S+ +person ana@example\.com .* live$`} {
			if !regexp.MustCompile(re).MatchString(out) {
				t.Fatalf("nfltr org status lists no %s:\n%s", re, out)
			}
		}
	})
	// Foot-guns: orders
	// that lost an organisation, this machine's own membership or the
	// issuer are refused before any change, with no terminal, each naming
	// the command that gets the person out; the organisation still serves.
	t.Run("foot-guns", func(t *testing.T) {
		t.Parallel()
		j := newJourney(t)
		laptop, box := j.machine("laptop", "admin"), j.machine("box", "admin")
		j.login(laptop, true)
		j.addMachine(laptop, box)
		second := filepath.Join(box.home, "second-recovery.key")
		j.refused(box, "nfltr org status", "org", "init", "--recovery-out", second)
		if _, err := os.Stat(second); !os.IsNotExist(err) {
			t.Fatalf("the refused org init on a member machine wrote a recovery key: %v", err)
		}
		// A second organisation in the account: the relay
		// keeps one organisation's status per account, so it could never
		// refuse a machine the second revokes. org init on a machine of the
		// account in no organisation is refused, naming the way out.
		vendor := j.machine("vendor", "admin")
		j.login(vendor, false)
		second = filepath.Join(vendor.home, "second-recovery.key")
		j.refused(vendor, "nfltr logout, nfltr login with that account, then nfltr org init", "org", "init", "--root", "file", "--recovery-out", second)
		if _, err := os.Stat(second); !os.IsNotExist(err) {
			t.Fatalf("the refused second organisation's init wrote a recovery key: %v", err)
		}
		// The recovery key's default place inside a git work tree (a home
		// kept in git, then pushed) is refused, naming --recovery-out.
		gitDir := filepath.Join(box.home, ".git")
		if err := os.Mkdir(gitDir, 0o700); err != nil {
			t.Fatal(err)
		}
		j.refused(box, "nfltr org init --recovery-out", "org", "init")
		if err := os.Remove(gitDir); err != nil {
			t.Fatal(err)
		}
		// No Secure Enclave here: rotate --root secure-enclave is refused
		// before any change, naming --root file.
		j.refused(laptop, "--root file", "org", "rotate", "--recovery-key-file", recoveryKey(laptop), "--root", "secure-enclave")
		j.refused(laptop, "nfltr logout", "machines", "revoke", laptop.name)
		j.refused(laptop, "nfltr logout --yes", "logout") // it asks first, and names box
		j.waitIssuer(laptop)
	})
	// Revoked: a member machine the owner revoked is told its real way
	// back (a new name: nfltr machines add, then nfltr join), not a login
	// that re-enrols the relay account and leaves it out of the
	// organisation; and that way works.
	t.Run("revoked", func(t *testing.T) {
		t.Parallel()
		j := newJourney(t)
		laptop, box := j.machine("laptop", "admin"), j.machine("box", "admin")
		j.login(laptop, true)
		j.addMachine(laptop, box)
		// The issuer's machine, from another one: moved first, never revoked.
		j.refused(box, "nfltr org move receive", "machines", "revoke", laptop.name)
		if out, err := j.cmd(laptop, "", false, "machines", "revoke", box.name).CombinedOutput(); err != nil {
			t.Fatalf("machines revoke %s: %v\n%s", box.name, err, out)
		}
		// Safe to re-run: the revoke again changes nothing and exits 0.
		if out, err := j.cmd(laptop, "", false, "machines", "revoke", box.name).CombinedOutput(); err != nil || !strings.Contains(string(out), "nothing to do") {
			t.Fatalf("machines revoke %s again: %v, want exit 0 and nothing to do\n%s", box.name, err, out)
		}
		out, err := j.cmd(box, "", false, "status").CombinedOutput()
		if err == nil || !strings.Contains(string(out), "nfltr machines add <new-name>") || !strings.Contains(string(out), "nfltr join --code-file") {
			t.Fatalf("nfltr status on the revoked member: %v, want the way back by a new name:\n%s", err, out)
		}
		again := &journeyMachine{name: "box2", home: box.home, config: box.config, account: box.account}
		if out, err := j.run("machine", box, j.machineCode(laptop, again, box.account, true)+"\n", false, "join", "--code-file", "-"); err != nil || !strings.Contains(out, "enrolled as box2") {
			t.Fatalf("nfltr join under the new name: %v, want enrolled as box2\n%s", err, out)
		}
		if out, err := j.cmd(box, "", false, "status").CombinedOutput(); err != nil {
			t.Fatalf("nfltr status after the join under a new name: %v\n%s", err, out)
		}
	})
	// Interrupts: each out-of-the-box command, stopped by SIGINT at each
	// point between its state writes, then run again (journey_interrupt_test.go).
	t.Run("interrupts", func(t *testing.T) {
		t.Parallel()
		interrupts(t)
	})
	t.Run("interrupts-sign-out", func(t *testing.T) { t.Parallel(); signOutInterrupts(t) })
	t.Run("cross-org/own-names", func(t *testing.T) { t.Parallel(); ownNames(t) })
	// Cross-org: a vendor's engineer reaches one service of the customer's
	// for a grant. two-accounts: each organisation in a relay account of its
	// own (the out-of-the-box case; both in the customer's account is
	// refused, foot-guns above).
	// issuer-off: the customer's issuer (its nfltr up) is stopped before
	// the vendor's request, so its status never lists it: the approver
	// reads it in the request box (nfltr-relay's approver read).
	for _, c := range []struct {
		name, vendorAccount string
		issuerOff           bool
	}{{"cross-org/two-accounts", "", false}, {"cross-org/issuer-off", "", true}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			crossOrg(t, c.vendorAccount, c.issuerOff)
		})
	}
}

var (
	requestRe = regexp.MustCompile(`\br-[0-9A-Za-z_-]+`)
	inviteRe  = regexp.MustCompile(`nfltr-invite:[0-9A-Za-z_.-]+`)
	grantRe   = regexp.MustCompile(`(?i)grant[^\n]*?\b([0-9a-f]{8,}|g-[0-9a-z]+)\b`)
)

// service runs the fake service manager's verb (bootout: stop;
// kickstart: start) for m's nfltr up, the issuer of m's organisation on
// its owner's machine (harness: the person's service manager).
func (j *journey) service(m *journeyMachine, verb, note string) {
	j.t.Helper()
	j.record("harness", m, "launchctl "+verb, note)
	pid, _ := os.ReadFile(filepath.Join(filepath.Dir(m.config), "fake-daemon.pid")) // #nosec G304 -- the test's own file
	c := j.cmd(m, "", false)
	c.Path, c.Args = filepath.Join(j.fake, "launchctl"), []string{"launchctl", verb}
	if out, err := c.CombinedOutput(); err != nil {
		j.t.Fatalf("launchctl %s for %s: %v\n%s", verb, m.name, err, out)
	}
	if verb != "bootout" {
		j.waitIssuer(m)
		return
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(pid)))
	if err != nil {
		j.t.Fatalf("%s's nfltr up has no pid: %v", m.name, err)
	}
	for deadline := time.Now().Add(30 * time.Second); exec.Command("kill", "-0", strconv.Itoa(n)).Run() == nil; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(deadline) {
			j.t.Fatalf("%s's nfltr up (pid %d) did not stop", m.name, n)
		}
	}
}

// ownNames: an engineer holds a customer's grant for db-1/ssh and has two
// machines of their own that serve ssh, box and one named db-1 as the
// customer's. nfltr ssh by a name alone reaches the engineer's own machine
// each time; the customer's is reached with --org only, its host key
// checked under the customer's organisation. Each server's forced command
// says whose it is.
func ownNames(t *testing.T) {
	j := newJourney(t)
	j.fakeSSH()
	customer, theirs := j.machine("customer", "admin"), j.machine("db-1", "admin")
	engineer, box, mine := j.machine("eng-1", ""), j.machine("box", "eng-1"), j.machine("db-1", "eng-1")
	if err := os.MkdirAll(filepath.Join(engineer.home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(engineer.home, ".ssh", "id_ed25519")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil { // #nosec G204 -- the test's own path
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	serveSSH := func(m *journeyMachine, says string) {
		keys := writeFile(t, m.home, "authorized_keys", `command="echo `+says+`" `+readFile(key+".pub"))
		c := j.cmd(m, "", false, "serve", "ssh", "--ssh", "--authorized-keys", keys)
		c.Env, c.Stdin = append(c.Env, "NFLTR_SHELL=/bin/sh"), nil
		startProc(t, "serve ssh: "+says, c)
	}
	j.login(customer, true)
	j.addMachine(customer, theirs)
	serveSSH(theirs, "customer db-1")
	j.login(engineer, true)
	for m, says := range map[*journeyMachine]string{box: "my box", mine: "my db-1"} {
		j.addMachine(engineer, m)
		serveSSH(m, says) // reached by the first rule, all all/*: one naming it would log in before the key, whose command says whose it is
	}
	invited, err := j.run("harness", customer, passphrases(1), true, "access", "invite", "db-1/ssh")
	if err != nil {
		t.Fatalf("access invite: %v\n%s", err, invited)
	}
	asked, err := j.run("harness", engineer, "", false, "access", "request", inviteRe.FindString(invited), "--for", "1h", "--reason", "journey")
	reach := regexp.MustCompile(`reach it with: nfltr (ssh --org o-\S+ db-1/ssh)`).FindStringSubmatch(asked)
	if err != nil || reach == nil {
		t.Fatalf("access request (%v) names no command that reaches db-1/ssh:\n%s", err, asked)
	}
	if out, err := j.run("harness", customer, passphrases(1), true, "access", "approve", requestRe.FindString(asked), "--yes"); err != nil {
		t.Fatalf("access approve: %v\n%s", err, out)
	}
	for _, c := range []struct {
		args []string
		says string
	}{
		{strings.Fields(reach[1]), "customer db-1"}, // first: the grant is held and works
		{[]string{"ssh", "box/ssh"}, "my box"},
		{[]string{"ssh", "db-1/ssh"}, "my db-1"},
	} {
		var stdout, stderr bytes.Buffer
		var err error
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) { //realclock: real nfltr and relay processes
			stdout.Reset()
			stderr.Reset()
			run := j.cmd(engineer, "", false, c.args...)
			run.Stdout, run.Stderr = &stdout, &stderr
			if err = run.Run(); err == nil {
				break
			}
		}
		if err != nil || strings.TrimSpace(stdout.String()) != c.says {
			t.Errorf("nfltr %s reached %q (%v), want %s\n%s", strings.Join(c.args, " "), stdout.String(), err, c.says, stderr.String())
		}
	}
	// At a terminal a person reads the command's output alone, and a
	// refusal as one line of text; a program reading a pipe gets the JSON
	// events of the nfltr pipe that ssh runs.
	for _, c := range []struct {
		target string
		pty    bool
		want   string // all of the output
	}{
		{"box/ssh", true, `^my box\s*$`},
		{"box/ssh", false, `(?s)"event":"open".*my box`},
		{"nobody/ssh", true, `^nfltr: not_found: nobody/ssh: [^\n]*\n[^{]*$`},
	} {
		out, _ := j.cmd(engineer, "", c.pty, "ssh", c.target, "--", "true").CombinedOutput()
		if !regexp.MustCompile(c.want).Match(out) {
			t.Errorf("nfltr ssh %s -- true (terminal: %v) printed, want %s:\n%s", c.target, c.pty, c.want, out)
		}
	}
}

func crossOrg(t *testing.T, vendorAccount string, issuerOff bool) {
	j := newJourney(t)
	customer, server, vendor := j.machine("customer", "admin"), j.machine("web", "admin"), j.machine("vendor", vendorAccount)
	j.login(customer, true)
	j.addMachine(customer, server)
	j.serve(server, "svc", "harness", "(the customer's service: story individual counts its steps)", "--e2ee")
	j.login(vendor, true)
	target := server.name + "/svc"
	// The customer's invite carries its organisation, the service and the
	// approver (the owner, named with the same passphrase).
	invited, err := j.run("invite", customer, passphrases(1), true, "access", "invite", target)
	code := inviteRe.FindString(invited)
	if err != nil || code == "" {
		t.Fatalf("customer access invite printed no code: %v\n%s", err, tail(invited, 20))
	}
	var cid string // the customer's organisation, as the request's output names it
	var wait []string
	if issuerOff {
		// The owner's machine holds the approvers rule the invite logged
		// (its keeper is the same nfltr up), then the issuer goes off.
		time.Sleep(5 * time.Second)
		j.service(customer, "bootout", "(the customer's issuer is off: the status will not list the request)")
		wait = []string{"--wait", "5s"} // no issuer answers it
	}
	request := func(dur string) string {
		out, err := j.run(journeyGoal, vendor, "", false, append([]string{"access", "request", code, "--for", dur, "--reason", "journey"}, wait...)...)
		if err != nil {
			t.Fatalf("vendor access request: %v\n%s", err, tail(out, 20))
		}
		return out
	}
	// A new grant after a revoke works, also when it ends before the
	// revoked one would have (the vendor's machine presented the revoked one
	// until its end), and with the issuer off, when no list the vendor
	// reads names the revoke.
	again := func() {
		id := requestRe.FindString(request("10m"))
		if out, err := j.run(journeyGoal, customer, passphrases(1), true, append([]string{"access", "approve", id, "--yes"}, wait...)...); err != nil {
			t.Fatalf("customer access approve %q after the revoke: %v\n%s", id, err, tail(out, 20))
		}
		if why := j.pipe(vendor, target, true, "--org", cid); why != "" {
			t.Fatalf("the vendor cannot reach %s by a new, shorter grant after the revoke: %s", target, why)
		}
	}
	out := request("1h")
	t.Logf("request:\n%s", out)
	id := requestRe.FindString(out)
	if m := regexp.MustCompile(`once approved, reach it with: nfltr pipe --org (o-\S+) ` + target).FindStringSubmatch(out); m != nil {
		cid = m[1]
	} else {
		t.Fatalf("the request does not name the command that reaches %s:\n%s", target, out)
	}
	if issuerOff { // the approver sees it, read in the request box
		if listed, _ := j.cmd(customer, "", false, "access", "grants").CombinedOutput(); !strings.Contains(string(listed), "request "+id+":") || !strings.Contains(string(listed), "not yet in the status") {
			t.Fatalf("the customer's access grants do not show request %s from the request box:\n%s", id, listed)
		}
	}
	if issuerOff {
		// Before the approval the vendor reads no service byte: its nfltr
		// holds no grant naming the target, though the relay would admit
		// the pair from the request box (the relay model Reach.tla
		// BoxAdmit); a dial with no grant is the serving machine's to
		// refuse in the handshake (relay client orgid
		// TestCrossGrantRefusalReasons "no grant").
		c := j.cmd(vendor, "hello journey", false, "pipe", target, "--open-timeout", "5s")
		var stdout, stderr bytes.Buffer
		c.Stdout, c.Stderr = &stdout, &stderr
		err := c.Run()
		if err == nil || stdout.Len() != 0 {
			t.Fatalf("before the approval the vendor read %q from %s (%v)", stdout.String(), target, err)
		}
		t.Logf("before the approval: %v %s", err, tail(stderr.String(), 5))
		j.refusalNamesRequest(stderr.String(), "before the approval")
	}
	j.sshRefusedAsPipe(vendor, target, cid, "before the approval")
	approved, err := j.run("approve", customer, passphrases(1), true, "access", "approve", id, "--yes")
	if err != nil {
		t.Logf("approve:\n%s", approved)
	}
	if m := regexp.MustCompile(`nfltr access approvers (\S+) (\S+?),? then`).FindStringSubmatch(approved); err != nil && m != nil {
		j.extra("the service names no approver: the root names one first", customer, passphrases(1), true, "access", "approvers", m[1], m[2])
		var b []byte // the same approve again: not counted twice
		b, err = j.cmd(customer, passphrases(1), true, "access", "approve", id, "--yes").CombinedOutput()
		approved = string(b)
	}
	if err != nil {
		t.Fatalf("customer access approve %q: %v\n%s", id, err, tail(approved, 20))
	}
	t.Logf("approve:\n%s", approved)
	// The name alone is the vendor's own organisation's, which has no such
	// machine: refused, naming the whole command.
	if bare := j.pipeRefusal(vendor, target); !strings.Contains(bare, "nfltr pipe --org "+cid+" "+target) {
		t.Fatalf("the bare name %s, which only the customer has, is not refused with the command that reaches it:\n%s", target, bare)
	}
	if why := j.pipe(vendor, target, true, "--org", cid); why != "" {
		t.Fatalf("the vendor cannot reach %s after the approval: %s", target, why)
	}
	j.sshRefusedAsPipe(vendor, server.name+"/other", cid, "for a service the grant does not name")
	if issuerOff {
		// The revoke with the issuer still off: the approver's machine puts
		// it in its revoke mailbox on the relay, which the serving machine
		// follows (relay spec/crossgrant DeliverM, MailRevokeBound); the
		// command names the run that lists it on the CRL once the issuer is
		// back. The vendor's sessions end within the bound.
		revoked, _ := j.run(journeyGoal, customer, passphrases(1), true, "access", "revoke", id, "--wait", "5s") // exits 1: the issuer did not take it
		if !strings.Contains(revoked, "the revoke is in your revoke mailbox on the relay") || !strings.Contains(revoked, "nfltr access revoke "+id+" again once the issuer runs") {
			t.Fatalf("customer access revoke with the issuer off:\n%s", tail(revoked, 20))
		}
		for deadline := time.Now().Add(60 * time.Second); j.pipeOnce(vendor, target, "--org", cid) == nil; time.Sleep(2 * time.Second) {
			if time.Now().After(deadline) {
				t.Fatalf("the vendor still reaches %s 60 s after the revoke with the issuer off", target)
			}
		}
		j.refusalNamesRequest(j.pipeRefusal(vendor, target, "--org", cid), "after the revoke")
		again()
		// The issuer back: it takes the request and the approval from the
		// box in order, and the serving machine's session lines.
		j.service(customer, "kickstart", "(the customer's issuer is back)")
		var log []byte
		for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(2 * time.Second) {
			log, _ = j.cmd(customer, "", false, "access", "log", "--service", "svc").CombinedOutput()
			if bytes.Contains(log, []byte("grant "+id+" by ")) || time.Now().After(deadline) {
				break
			}
		}
		if !bytes.Contains(log, []byte("grant "+id+" by ")) {
			t.Fatalf("no session of grant %s in the customer's access log:\n%s", id, tail(string(log), 20))
		}
		return // revoked above, with the issuer off
	}
	grants, _ := j.cmd(customer, "", false, "access", "grants").CombinedOutput()
	t.Logf("grants:\n%s", grants)
	g := grantRe.FindSubmatch(grants)
	if g == nil {
		t.Fatalf("no grant in nfltr access grants:\n%s", grants)
	}
	held := j.holdPipe(vendor, target, "--org", cid)
	if out, err := j.run(journeyGoal, customer, passphrases(1), true, "access", "revoke", string(g[1])); err != nil {
		t.Fatalf("customer access revoke: %v\n%s", err, tail(out, 20))
	}
	// The session open across the revoke ends saying who ended it and what
	// to run, whichever of the relay and the serving machine cut it first.
	if ended := held(); !regexp.MustCompile(`"reason":"ERROR_REASON_ACCESS_REVOKED".*the organisation serving it revoked this access; to ask again: nfltr access request ` + regexp.QuoteMeta(target) + ` --org o-\S+ --reason WHY`).MatchString(ended) {
		t.Fatalf("the vendor's open session does not say it was revoked:\n%s", ended)
	} else {
		t.Logf("the vendor's open session at the revoke:\n%s", ended)
	}
	for deadline := time.Now().Add(60 * time.Second); j.pipeOnce(vendor, target, "--org", cid) == nil; time.Sleep(2 * time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("the vendor still reaches %s 60 s after the revoke", target)
		}
	}
	j.refusalNamesRequest(j.pipeRefusal(vendor, target, "--org", cid), "after the revoke")
	j.sshRefusedAsPipe(vendor, target, cid, "after the revoke")
	// The vendor's own list says so too, with the next command, and no
	// longer that it may use the service.
	listed, err := j.cmd(vendor, "", false, "access", "grants").CombinedOutput()
	if err != nil || !regexp.MustCompile(`organisation o-\S+ revoked it at \S+: this machine may no longer use \S+; to ask again: nfltr access request `+regexp.QuoteMeta(target)+` --org o-\S+`).Match(listed) || bytes.Contains(listed, []byte("may use")) {
		t.Fatalf("the vendor's access grants after the revoke (%v):\n%s", err, listed)
	}
	t.Logf("the vendor's grants after the revoke:\n%s", listed)
	again()
}

// holdPipe opens nfltr pipe target on m and keeps it open once the echo
// came back; the returned func waits at most 60 s for the session to end
// by itself and returns its stderr.
func (j *journey) holdPipe(m *journeyMachine, target string, args ...string) func() string {
	j.t.Helper()
	c := j.cmd(m, "", false, append([]string{"pipe", target, "--open-timeout", "15s"}, args...)...)
	c.Stdin = nil
	in, err := c.StdinPipe()
	if err != nil {
		j.t.Fatal(err)
	}
	out, err := c.StdoutPipe()
	if err != nil {
		j.t.Fatal(err)
	}
	var stderr bytes.Buffer
	c.Stderr = &stderr
	if err := c.Start(); err != nil {
		j.t.Fatal(err)
	}
	stop := time.AfterFunc(60*time.Second, func() { _ = c.Process.Kill() })
	_, _ = io.WriteString(in, "held")
	if _, err := io.ReadFull(out, make([]byte, 4)); err != nil {
		stop.Stop()
		_ = c.Process.Kill()
		_ = c.Wait()
		j.t.Fatalf("nfltr pipe %s on %s: no echo (%v):\n%s", target, m.name, err, stderr.String())
	}
	return func() string {
		stop.Reset(60 * time.Second)
		_, _ = io.Copy(io.Discard, out)
		_ = c.Wait()
		stop.Stop()
		return stderr.String()
	}
}

// pipeRefusal is the stderr of nfltr pipe target from m, which must fail.
func (j *journey) pipeRefusal(m *journeyMachine, target string, args ...string) string {
	j.t.Helper()
	c := j.cmd(m, "hello journey", false, append([]string{"pipe", target, "--open-timeout", "5s"}, args...)...)
	var stdout, stderr bytes.Buffer
	c.Stdout, c.Stderr = &stdout, &stderr
	if err := c.Run(); err == nil || stdout.Len() != 0 {
		j.t.Fatalf("nfltr pipe %s on %s: read %q (%v), want a refusal", target, m.name, stdout.String(), err)
	}
	return stderr.String()
}

// sshRefusedAsPipe: nfltr ssh --org org target from m, which holds no live
// grant for it, is refused in the words of nfltr pipe --org. After a
// revoke the two may read the customer's CRL on either side of its
// listing, so they are asked again until they agree.
func (j *journey) sshRefusedAsPipe(m *journeyMachine, target, org, when string) {
	j.t.Helper()
	said := regexp.MustCompile(`"code":"[^\n]*"message":"(?:[^"\\]|\\.)*"`)
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(2 * time.Second) { //realclock: real nfltr and relay processes
		want := said.FindString(j.pipeRefusal(m, target, "--org", org))
		out, err := j.cmd(m, "", false, "ssh", "--org", org, "--open-timeout", "5s", target, "--", "-o", "BatchMode=yes", "true").CombinedOutput()
		if err == nil || bytes.Contains(out, []byte("panic:")) {
			j.t.Fatalf("nfltr ssh --org %s %s %s (%v), want a refusal:\n%s", org, target, when, err, tail(string(out), 20))
		}
		if want != "" && strings.Contains(string(out), want) {
			j.refusalNamesRequest(string(out), when)
			return
		}
		if time.Now().After(deadline) {
			j.t.Fatalf("nfltr ssh --org %s %s %s does not say what nfltr pipe says, %s:\n%s", org, target, when, want, tail(string(out), 20))
		}
	}
}

// refusalNamesRequest: a vendor's engineer refused for want of a grant
// (after a revoke) is told the next command, nfltr access request with the
// customer's organisation (the relay's refusal named none); before the
// approval, that its request waits, and nothing to ask again.
func (j *journey) refusalNamesRequest(stderr, when string) {
	j.t.Helper()
	if when == "before the approval" {
		if !regexp.MustCompile(`request r-\S+ is waiting on approver`).MatchString(stderr) || strings.Contains(stderr, "nfltr access request") {
			j.t.Fatalf("the vendor's refusal %s does not say its request waits on its approver, or says to ask again:\n%s", when, tail(stderr, 10))
		}
		return
	}
	if !regexp.MustCompile(`nfltr access request \S+/\S+ --org o-\S+`).MatchString(stderr) {
		j.t.Fatalf("the vendor's refusal %s names no nfltr access request WHERE/SERVICE --org ID:\n%s", when, tail(stderr, 10))
	}
}

// pipeOnce is one nfltr pipe target from m (not a typed step): nil when
// the echo came back.
func (j *journey) pipeOnce(m *journeyMachine, target string, args ...string) error {
	c := j.cmd(m, "hello journey", false, append([]string{"pipe", target, "--open-timeout", "5s"}, args...)...)
	out, err := c.Output()
	if err == nil && string(out) != "hello journey" {
		err = fmt.Errorf("read %q", out)
	}
	return err
}
