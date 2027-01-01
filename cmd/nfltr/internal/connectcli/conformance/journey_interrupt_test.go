// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/relay/client/appenrol/idptest"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// The interrupts story: each out-of-the-box command is stopped by SIGINT
// at each point between two of its state writes (teststep.Here, which only
// the tests' build acts on), or a while after it sent a write and waits
// for its answer (the issuer down), and run again as typed. Run again it
// completes, or names the command that gets the person out; a run again
// that does neither is a half-done machine, and fails the story.

type interruptRow struct{ cmd, step, result string }

var (
	// errPrefix is an error line's "nfltr <command>: " prefix, not a fix.
	errPrefix = regexp.MustCompile(`(?m)^nfltr [a-z -]+: `)
	fixRe     = regexp.MustCompile(`nfltr [a-z][a-z-]*( [a-z][a-z-]*)?`)
	grantOut  = regexp.MustCompile(`approved: grant (\S+),`)
)

// interrupt runs nfltr args on m and sends it SIGINT at step: stopped there,
// or, with after > 0, that long after it passed step. reached is false
// when it exited without passing step.
func (j *journey) interrupt(m *journeyMachine, stdin string, pty bool, step string, after time.Duration, args ...string) (out string, reached bool) {
	j.t.Helper()
	c := j.cmd(m, stdin, pty, args...)
	stop := step
	if after > 0 {
		stop = "-" // announce every point, stop at none
	}
	c.Env = append(c.Env, teststep.Env+"="+stop)
	p := startProc(j.t, "interrupt "+m.name+" "+step, c)
	at := regexp.MustCompile(`nfltr-test-step ` + regexp.QuoteMeta(step) + ` pid (\d+)`)
	var pid int
	for deadline := time.Now().Add(3 * time.Minute); pid == 0; {
		if s := at.FindStringSubmatch(p.output()); s != nil {
			pid, _ = strconv.Atoi(s[1])
			break
		}
		select {
		case <-p.done:
			return p.output(), false
		case <-time.After(100 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			j.t.Fatalf("nfltr %s on %s reached no %s in 3 minutes:\n%s", strings.Join(args, " "), m.name, step, tail(p.output(), 30))
		}
	}
	time.Sleep(after)
	if err := syscall.Kill(pid, syscall.SIGINT); err != nil && !errors.Is(err, syscall.ESRCH) {
		j.t.Fatalf("SIGINT %d: %v", pid, err)
	}
	p.exitCode(j.t, 30*time.Second)
	return p.output(), true
}

// files is what m's config directory holds (the service manager's own
// files left out).
func (j *journey) files(m *journeyMachine) string {
	dir := filepath.Dir(m.config)
	var names []string
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() != "daemon.log" && d.Name() != "fake-daemon.pid" {
			rel, _ := filepath.Rel(dir, p)
			names = append(names, rel)
		}
		return nil
	})
	return strings.Join(names, " ")
}

// interruptStep interrupts nfltr args on m at step (j.interrupt), runs
// between (the issuer back up), and runs the same command again: it
// completes (exit 0, and done, when set, finds nothing missing), or names
// the command that fixes it, or the row is open.
func (j *journey) interruptStep(rows *[]interruptRow, cmd, step string, after time.Duration, between func(), done func() string, m *journeyMachine, stdin string, pty bool, args ...string) string {
	j.t.Helper()
	name := step
	if after > 0 {
		name += fmt.Sprintf(" +%s", after)
	}
	out, reached := j.interrupt(m, stdin, pty, step, after, args...)
	if between != nil {
		between()
	}
	if !reached {
		j.t.Logf("[interrupt] %s at %s: not reached\n%s", cmd, name, tail(out, 15))
		*rows = append(*rows, interruptRow{cmd, name, "not reached"})
		return ""
	}
	left := j.files(m)
	again, err := j.cmd(m, stdin, pty, args...).CombinedOutput()
	result := "complete"
	if err == nil && done != nil {
		if missing := done(); missing != "" {
			result = "half-done open (exit 0, " + missing + ")"
		}
	}
	if err != nil {
		result = "half-done open"
		if fix := fixRe.FindString(errPrefix.ReplaceAllString(string(again), "")); fix != "" {
			result = "names " + fix
		}
	}
	j.t.Logf("[interrupt] %s at %s: %s\n  left: %s\n  interrupted run:\n%s\n  run again (%v):\n%s", cmd, name, result, left, tail(out, 8), err, tail(string(again), 12))
	*rows = append(*rows, interruptRow{cmd, name, result})
	return string(again)
}

// serviceUp stops (up false) or starts m's service as its service manager
// does (the fake one), and with up waits until it serves the issuer.
func (j *journey) serviceUp(m *journeyMachine, up bool) {
	j.t.Helper()
	name, args := "launchctl", map[bool][]string{false: {"bootout"}, true: {"kickstart"}}[up]
	if runtime.GOOS == "linux" {
		name, args = "systemctl", map[bool][]string{false: {"--user", "disable"}, true: {"--user", "restart"}}[up]
	}
	c := exec.Command(filepath.Join(j.fake, name), args...) // #nosec G204 -- the test's fake service manager
	c.Env = j.cmd(m, "", false).Env
	j.record("harness", m, name+" "+strings.Join(args, " "), "(the issuer's service down or up)")
	if out, err := c.CombinedOutput(); err != nil {
		j.t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	if up {
		j.waitIssuer(m)
	}
}

// reportInterrupts prints the rows at t's end, and fails on an open one.
func reportInterrupts(t *testing.T, rows *[]interruptRow) {
	t.Cleanup(func() {
		var b strings.Builder
		var open []string
		for _, r := range *rows {
			fmt.Fprintf(&b, "  %-14s %-40s %s\n", r.cmd, r.step, r.result)
			if strings.HasPrefix(r.result, "half-done open") {
				open = append(open, r.cmd+" at "+r.step)
			}
		}
		t.Logf("interrupts:\n%s", b.String())
		if len(open) > 0 {
			t.Errorf("run again after an interrupt, neither completed nor named a command:\n  %s", strings.Join(open, "\n  "))
		}
	})
}

// has is "" when every path is in m's config directory, else the first
// one that is not; lacks the same for paths that must be gone.
func has(m *journeyMachine, want bool, paths ...string) func() string {
	return func() string {
		for _, p := range paths {
			if _, err := os.Stat(filepath.Join(filepath.Dir(m.config), p)); (err == nil) != want {
				return map[bool]string{true: "no ", false: "still "}[want] + p
			}
		}
		return ""
	}
}

// orgIDOf is the id of the organisation that m is in.
func (j *journey) orgIDOf(m *journeyMachine) string {
	j.t.Helper()
	st, err := j.cmd(m, "", false, "org", "status", "--json").Output()
	org := regexp.MustCompile(`"id"\s*:\s*"(o-[^"]+)"`).FindSubmatch(st)
	if err != nil || org == nil {
		j.t.Fatalf("org status --json names no organisation id: %v %s", err, st)
	}
	return string(org[1])
}

func interrupts(t *testing.T) {
	j := newJourney(t)
	var rows []interruptRow
	reportInterrupts(t, &rows)
	laptop := j.machine("laptop", "admin")
	j.login(laptop, true)
	// nfltr org init on a machine with its relay account and no organisation.
	for i, step := range []string{"org-init/recovery-key", "org-init/issuer-key", "org-init/second-recovery-key", "org-init/member-log",
		"org-init/checkpoint", "org-init/log", "org-init/rule", "org-init/bind-relay", "org-init/join-self", "org-init/admin-self", "org-init/daemon"} {
		m := j.machine(fmt.Sprintf("init%d", i), "")
		j.login(m, false)
		rec := filepath.Join(m.home, "nfltr-org-recovery.key")
		j.interruptStep(&rows, "org init", step, 0, nil, has(m, true, "org/machine/machine.pem", "daemon.yaml"), m, passphrases(2), true, "org", "init", "--recovery-out", rec, "--root", "file")
	}
	// The same on a Mac whose root is in its Secure Enclave (the test
	// binary's fake): no passphrase; the first step leaves only the root's
	// reference.
	if runtime.GOOS == "darwin" {
		j.touchID = true
		for i, step := range []string{"org-init/recovery-key", "org-init/issuer-key", "org-init/member-log", "org-init/log", "org-init/bind-relay", "org-init/join-self", "org-init/admin-self", "org-init/daemon"} {
			m := j.machine(fmt.Sprintf("se-init%d", i), "")
			j.login(m, false)
			rec := filepath.Join(m.home, "nfltr-org-recovery.key")
			j.interruptStep(&rows, "org init (SE)", step, 0, nil, has(m, true, "org/machine/machine.pem", "daemon.yaml"), m, "", true, "org", "init", "--recovery-out", rec, "--root", "secure-enclave")
		}
		j.touchID = false
	}

	// nfltr join with nfltr machines add's code.
	for i, step := range []string{"join/relay-enrol", "enrol/save-relay", "join/org"} {
		m := j.machine(fmt.Sprintf("join%d", i), "admin")
		j.interruptStep(&rows, "join", step, 0, nil, has(m, true, "org/machine/machine.pem"), m, j.machineCode(laptop, m, m.account, true)+"\n", false, "join", "--code-file", "-")
	}

	// nfltr login --join INVITE --code-file CODE: the laptop is not the
	// relay's admin machine, so its invite names the relay without a code;
	// the relay operator's code enrols the person's machine (the relay
	// code is spent by the first run).
	for i, step := range []string{"join/relay-enrol", "enrol/save-relay"} {
		person := fmt.Sprintf("p%d@example.com", i)
		idp := idptest.New(person)
		t.Cleanup(idp.Close)
		m := j.machine(fmt.Sprintf("inv%d", i), "admin")
		inv, code := filepath.Join(m.home, "invite"), filepath.Join(m.home, "relay.code")
		if out, err := j.cmd(laptop, passphrases(1), true, "people", "invite", person, "--sign-in", idp.URL, "--client-id", "nfltr", "--out", inv).CombinedOutput(); err != nil {
			t.Fatalf("people invite %s: %v\n%s", person, err, out)
		}
		if err := os.WriteFile(code, j.relayCode(m), 0o600); err != nil {
			t.Fatal(err)
		}
		j.interruptStep(&rows, "login --join", step, 0, nil, has(m, true, "org/machine/machine.pem"), m, "", false, "login", "--join", inv, "--code-file", code)
	}

	// nfltr machines add on the organisation's machine.
	for i, step := range []string{"machines-add/relay-code", "machines-add/print"} {
		j.interruptStep(&rows, "machines add", step, 0, nil, nil, laptop, "", false, "machines", "add", fmt.Sprintf("add%d", i))
	}

	// nfltr access allow, approve and revoke: stopped before the write, and
	// 3 s after it was sent while the issuer, down, answers nothing.
	down := func() { j.serviceUp(laptop, false) }
	up := func() { j.serviceUp(laptop, true) }
	variants := []time.Duration{0, 3 * time.Second}
	for i, after := range variants {
		if after > 0 {
			down()
		}
		j.interruptStep(&rows, "access allow", "access-allow/send", after, map[bool]func(){true: up}[after > 0], nil, laptop, passphrases(1), true,
			"access", "allow", "all", fmt.Sprintf("%s/svc%d", laptop.name, i))
	}
	if out, err := j.cmd(laptop, passphrases(1), true, "access", "approvers", laptop.name+"/svc", orgpki.OwnerPerson(j.orgIDOf(laptop))).CombinedOutput(); err != nil {
		t.Fatalf("access approvers: %v\n%s", err, out)
	}
	req := j.machine("req", "admin")
	j.addMachine(laptop, req)
	request := func() string {
		out, err := j.cmd(req, "", false, "access", "request", laptop.name+"/svc", "--for", "1h", "--reason", "interrupts").CombinedOutput()
		id := requestRe.FindString(string(out))
		if err != nil || id == "" {
			t.Fatalf("access request: %v\n%s", err, out)
		}
		return id
	}
	for _, after := range variants {
		id := request()
		if after > 0 {
			down()
		}
		j.interruptStep(&rows, "access approve", "access-approve/send", after, map[bool]func(){true: up}[after > 0], nil, laptop, "", false,
			"access", "approve", id, "--yes")
	}
	for _, after := range variants {
		out, err := j.cmd(laptop, "", false, "access", "approve", request(), "--yes").CombinedOutput()
		g := grantOut.FindSubmatch(out)
		if err != nil || g == nil {
			t.Fatalf("access approve: %v\n%s", err, out)
		}
		if after > 0 {
			down()
		}
		j.interruptStep(&rows, "access revoke", "access-revoke/send", after, map[bool]func(){true: up}[after > 0], nil, laptop, "", false,
			"access", "revoke", string(g[1]))
	}

	// nfltr logout on a machine of the organisation.
	for i, step := range []string{"logout/revoke", "logout/forget", "logout/remove-machine.key", "logout/remove-machine.json", "logout/remove-machine", "logout/remove-machine.removed", "logout/remove-machine.host"} {
		m := j.machine(fmt.Sprintf("out%d", i), "admin")
		j.addMachine(laptop, m)
		j.interruptStep(&rows, "logout", step, 0, nil, has(m, false, "machine.key", "machine.json", "org/machine", "org/machine.removed", "machine.host"), m, "", false, "logout")
	}
}

// signOutInterrupts is nfltr logout on the computer that runs its organisation,
// and the sign-in that goes on with it, each stopped between its steps: signed
// in or signed out, never half (spec/identity/SignOut.tla).
func signOutInterrupts(t *testing.T) {
	j := newJourney(t)
	j.touchID = runtime.GOOS == "darwin"
	var rows []interruptRow
	reportInterrupts(t, &rows)
	for i, step := range []string{"logout/keep", "logout/forget"} { // logout/revoke is a relay with accounts (TestLogoutAgainFinishesTheSignOut)
		m := j.machine(fmt.Sprintf("keep%d", i), "")
		j.login(m, true)
		id := j.orgIDOf(m)
		j.interruptStep(&rows, "logout (issuer)", step, 0, nil, func() string {
			return has(m, true, "org.signed-out/issuer.key")() + has(m, false, "org", "machine.key", "machine.json")()
		}, m, "", false, "logout", "--yes")
		signedOut := time.Now() //realclock: real nfltr processes
		note, err := os.ReadFile(filepath.Join(filepath.Dir(m.config), "org.signed-out", "signed-out.json"))
		if err != nil {
			t.Fatal(err)
		}
		account := regexp.MustCompile(`m-[a-z0-9]+`).FindString(string(note)) // the relay's operator makes the code in it
		code := filepath.Join(m.home, "again.code")
		if err := os.WriteFile(code, j.relayCodeIn(m, account), 0o600); err != nil {
			t.Fatal(err)
		}
		// A relay of one's own keeps the name until its operator revokes the old
		// machine there: after the code, which an account with no machine does not get.
		if out, err := exec.Command(nfltrtestbin.Relay(t), "machines", "revoke", "--data-dir", filepath.Join(j.r.dir, "relay"), account).CombinedOutput(); err != nil { // #nosec G204 -- the pinned relay
			t.Fatalf("nfltr-relay machines revoke: %v\n%s", err, out)
		}
		for taken := regexp.MustCompile(`"revoked":\[[^\]]*` + account); !taken.MatchString(j.r.proc.output()); time.Sleep(100 * time.Millisecond) { //realclock: real nfltr processes
			if time.Now().After(signedOut.Add(time.Minute)) { //realclock: real nfltr processes
				t.Fatal("the relay did not take the revoke in a minute")
			}
		}
		j.interruptStep(&rows, "login (issuer)", "login/resume", 0, nil, func() string {
			if got := j.orgIDOf(m); got != id {
				return "organisation " + got + ", was " + id
			}
			return has(m, false, "org.signed-out")()
		}, m, "", false, "login", "--relay", "127.0.0.1:"+strconv.Itoa(j.r.port), "--proxy-url", "https://"+j.r.httpAddr(), "--cert-sha256", j.r.pin, "--code-file", code)
		if rows[len(rows)-1].result != "complete" {
			t.Fatal("the sign-in did not go on")
		}
		j.waitIssuer(m)
	}
}
