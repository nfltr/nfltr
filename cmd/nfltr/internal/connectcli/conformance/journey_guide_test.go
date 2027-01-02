// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/appenrol/idptest"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// guideRun is a demo done from its guide alone: the commands are the "$ "
// lines of the page's blocks tagged demo="ID MACHINE",
// typed as written, in the page's order. A
// guide that changes a command changes what the row runs; a command the
// row does not reach, or finds on another machine, fails it. The row fails
// past its budget of wall time or of hand steps (each command, and each
// answer or secret typed at a prompt or carried between machines). A hand
// step is what nfltr asks of the person: the service they came to publish
// and the client they use it with are their own, so the harness's.
type guideRun struct {
	j      *journey
	page   string
	lines  []guideLine
	next   int
	seen   string            // every output so far: where a reader finds a <placeholder>'s value
	values map[string]string // <placeholder> -> the regexp whose group 1 is its value in seen
	own    []string          // old, new: what is the reader's own (a port)
	first  int               // the demo's first step in j.steps
	began  time.Time
}

type guideLine struct {
	who, cmd string
	says     string // the first line of output the page shows under cmd
}

var (
	guideFenceRe = regexp.MustCompile("(?ms)^```[a-z]+ \\{([^\n]*)\\}\n(.*?)^```$")
	guideDemoRe  = regexp.MustCompile(`\bdemo="(\S+) (\S+)"`)
	guideHoleRe  = regexp.MustCompile(`<[a-z][a-z' -]*>`)
)

// guide is the demo id of web/docs/guides/page, its clock started.
func (j *journey) guide(page, id string, values map[string]string) *guideRun {
	j.t.Helper()
	return &guideRun{j: j, page: page, lines: j.guideLines(page, id), values: values, first: len(j.steps), began: time.Now()}
}

// guideLines are the commands web/docs/guides/page tags demo="id ...".
func (j *journey) guideLines(page, id string) []guideLine {
	j.t.Helper()
	b, err := os.ReadFile(filepath.Join("../../../../..", "web", "docs", "guides", page)) // #nosec G304 -- the repository's own guide
	if err != nil {
		j.t.Fatal(err)
	}
	var lines []guideLine
	for _, m := range guideFenceRe.FindAllStringSubmatch(string(b), -1) {
		d := guideDemoRe.FindStringSubmatch(m[1])
		if d == nil || d[1] != id {
			continue
		}
		shown := true
		for l := range strings.Lines(m[2]) {
			l = strings.TrimSpace(l)
			if c, ok := strings.CutPrefix(l, "$ "); ok {
				lines = append(lines, guideLine{who: d[2], cmd: c})
				shown = false
			} else if n := len(lines); n > 0 && !shown {
				lines[n-1].says, shown = l, true
			}
		}
	}
	if len(lines) == 0 {
		j.t.Fatalf("%s has no command tagged demo=%q", page, id)
	}
	return lines
}

// oneCommand installs nfltr and runs it with what follows: one step of a
// guide, typed here as this tree's nfltr alone (take).
const oneCommand = "curl -fsSL https://nfltr.xyz/install.sh | sh -s -- "

// install counts page's install commands (demo="install machine") on each
// machine. They are not run: they download the published release, and the
// row runs this tree's nfltr. A guide whose own commands install (oneCommand)
// leaves only the page's PATH line.
func (g *guideRun) install(page string, ms ...*journeyMachine) {
	g.j.t.Helper()
	for _, m := range ms {
		for _, l := range g.j.guideLines(page, "install") {
			own := slices.ContainsFunc(g.lines, func(x guideLine) bool { return strings.HasPrefix(x.cmd, oneCommand) })
			if own && strings.HasPrefix(l.cmd, "curl ") {
				continue
			}
			g.j.record(journeyGoal, m, l.cmd, "("+page+"; not run)")
		}
	}
}

// take is the guide's next command, which must be who's, as a reader types
// it: each <placeholder> replaced by the value an earlier output showed.
func (g *guideRun) take(who string) string {
	g.j.t.Helper()
	if g.next == len(g.lines) {
		g.j.t.Fatalf("%s: no command left for %s", g.page, who)
	}
	l := g.lines[g.next]
	g.next++
	if l.who != who {
		g.j.t.Fatalf("%s: the next command is %s's (%s), want one of %s", g.page, l.who, l.cmd, who)
	}
	cmd := guideHoleRe.ReplaceAllStringFunc(l.cmd, func(hole string) string {
		re, ok := g.values[hole]
		if !ok {
			g.j.t.Fatalf("%s: %s: the row knows no value of %s", g.page, l.cmd, hole)
		}
		all := regexp.MustCompile(re).FindAllStringSubmatch(g.seen, -1)
		if all == nil {
			g.j.t.Fatalf("%s: %s: no output so far shows %s (%s):\n%s", g.page, l.cmd, hole, re, tail(g.seen, 40))
		}
		return all[len(all)-1][1]
	})
	if args, ok := strings.CutPrefix(cmd, oneCommand); ok {
		cmd = "nfltr " + args
	}
	return strings.NewReplacer(g.own...).Replace(cmd)
}

// line is take, recorded as typed on m.
func (g *guideRun) line(m *journeyMachine, who string) string {
	g.j.t.Helper()
	cmd := g.take(who)
	g.j.record(journeyGoal, m, g.lines[g.next-1].cmd, "("+g.page+")")
	return cmd
}

// run types who's next command on m, at a terminal with the answers typed
// at its prompts, and returns its output; it must exit 0.
func (g *guideRun) run(m *journeyMachine, who string, answers ...string) string {
	g.j.t.Helper()
	out, ended := g.runFor(2*time.Minute, m, who, answers...)
	if !ended {
		g.j.t.Fatalf("%s: %s on %s did not end within 2 minutes:\n%s", g.page, g.lines[g.next-1].cmd, m.name, tail(out, 30))
	}
	return out
}

// runFor is run for a command that may not end: past limit it is killed
// and ended is false.
func (g *guideRun) runFor(limit time.Duration, m *journeyMachine, who string, answers ...string) (out string, ended bool) {
	g.j.t.Helper()
	cmd := g.line(m, who)
	g.typed(m, answers...)
	c := g.j.shell(m, cmd, len(answers) > 0)
	in, err := c.StdinPipe() // open until the command ends, as a terminal is
	if err != nil {
		g.j.t.Fatal(err)
	}
	at := time.Now()
	var buf bytes.Buffer
	var to io.Writer = &buf
	if g.j.boxes != nil {
		b := g.j.boxes.browser(g.j.t, m, &buf)
		defer b.closed()
		to = b
	}
	c.Stdout, c.Stderr = to, to
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // killed with what it started (ssh, its ProxyCommand)
	c.WaitDelay = 50 * time.Second                      // only against a child that keeps the pipe
	if err := c.Start(); err != nil {
		g.j.t.Fatal(err)
	}
	hung := time.AfterFunc(limit, func() { _ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL) })
	_, _ = io.WriteString(in, strings.Join(append(answers, ""), "\n"))
	err = c.Wait()
	b := buf.Bytes()
	ended = hung.Stop()
	out = strings.ReplaceAll(string(b), "\r", "")
	g.j.t.Logf("  %.1f s\n%s", time.Since(at).Seconds(), tail(out, 25))
	g.j.touches(m, b)
	g.seen += out + "\n"
	if ended && err != nil {
		g.j.t.Fatalf("%s: %s on %s: %v\n%s", g.page, cmd, m.name, err, tail(out, 30))
	}
	return out, ended
}

// refused types who's next command on m, which the page says is refused:
// it must fail, in the words the page shows under it (up to their "...").
func (g *guideRun) refused(m *journeyMachine, who string) {
	g.j.t.Helper()
	cmd := g.take(who)
	l := g.lines[g.next-1]
	g.j.record("refused", m, l.cmd, "("+g.page+")")
	want := strings.TrimSuffix(l.says, " ...")
	if want == "" {
		g.j.t.Fatalf("%s: the page shows no refusal under %s", g.page, l.cmd)
	}
	c := g.j.shell(m, cmd, true) // at a terminal: its words are the reader's, not a program's JSON
	c.Stdin = strings.NewReader("")
	out, err := c.CombinedOutput()
	if err == nil || !strings.Contains(string(out), want) {
		g.j.t.Fatalf("%s: %s on %s: %v, want the refusal the page shows, %q:\n%s", g.page, cmd, m.name, err, want, tail(string(out), 30))
	}
	g.j.t.Logf("  %s", tail(string(out), 5))
}

// start types who's next command on m, which keeps running, and waits
// until it says ready.
func (g *guideRun) start(m *journeyMachine, who, ready string) *proc {
	g.j.t.Helper()
	cmd := g.line(m, who)
	p := startProc(g.j.t, cmd, g.j.shell(m, cmd, false))
	re := regexp.MustCompile(ready)
	p.waitFor(g.j.t, 60*time.Second, re.MatchString)
	g.seen += p.output() + "\n"
	return p
}

// typed counts the answers a person types at a prompt.
func (g *guideRun) typed(m *journeyMachine, answers ...string) {
	for range answers {
		g.j.record("typed", m, "(an answer at the prompt)", "")
	}
}

// login is the guide's nfltr login on m, the first machine of an account:
// with the flags that name the test's relay (journey.login).
func (g *guideRun) login(m *journeyMachine, who string) {
	g.j.t.Helper()
	if cmd := g.take(who); cmd != "nfltr login" {
		g.j.t.Fatalf("%s: %s, want nfltr login", g.page, cmd)
	}
	g.j.login(m, true)
}

// addMachine is the guide's nfltr machines add on issuer and nfltr join on
// m, the code pasted at its prompt.
func (g *guideRun) addMachine(issuer *journeyMachine, whoIssuer string, m *journeyMachine, who string) {
	g.j.t.Helper()
	code := g.j.carriedCode(g.run(issuer, whoIssuer), m, m.account, true)
	g.run(m, who, code)
}

// done ends the demo: every command of the guide was typed, in exactly hand
// steps (a guide that needs fewer lowers the number) and within budget.
func (g *guideRun) done(hand int, budget time.Duration) {
	g.j.t.Helper()
	took := time.Since(g.began)
	if g.next != len(g.lines) {
		g.j.t.Errorf("%s: %d of the demo's commands were not typed, the first: %s", g.page, len(g.lines)-g.next, g.lines[g.next].cmd)
	}
	did := 0
	for _, s := range g.j.steps[g.first:] {
		if s.kind != "harness" && s.kind != "refused" {
			did++
		}
	}
	g.j.t.Logf("DEMO %s: %d hand steps (at most %d), %.1f s of commands (at most %s)", g.page, did, hand, took.Seconds(), budget)
	if did > hand {
		g.j.t.Errorf("%s: %d hand steps, at most %d", g.page, did, hand)
	}
	if did < hand {
		g.j.t.Errorf("%s: %d hand steps, fewer than the %d allowed: lower the number, so it never rises again", g.page, did, hand)
	}
	if took > budget {
		g.j.t.Errorf("%s: %s, at most %s", g.page, took, budget)
	}
}

// demoBacklog are the checks of the demos the product fails today, each with
// what is missing. A check listed here logs RED and does not fail the row;
// one that holds again fails it until its line is deleted.
var demoBacklog = map[string]string{}

// check is one check of a demo: a failure unless demoBacklog lists it.
func (j *journey) check(name string, ok bool, got string) {
	j.t.Helper()
	missing, known := demoBacklog[name]
	switch {
	case !ok && known:
		j.t.Logf("RED (backlog) %s: %s\n%s", name, missing, got)
	case !ok:
		j.t.Errorf("%s:\n%s", name, got)
	case known:
		j.t.Errorf("%s holds now: delete its line of demoBacklog", name)
	}
}

// shell is a guide's command line on m, run by bash as typed in m's home
// (pty: at a terminal).
func (j *journey) shell(m *journeyMachine, line string, pty bool) *exec.Cmd {
	argv := []string{"bash", "-euo", "pipefail", "-c", line}
	if pty && runtime.GOOS == "linux" {
		argv = []string{"script", "-qec", "bash -euo pipefail -c '" + strings.ReplaceAll(line, "'", `'\''`) + "'", "/dev/null"}
	} else if pty {
		argv = append([]string{"script", "-q", "/dev/null"}, argv...)
	}
	if j.boxes != nil {
		return j.boxes.cmd(m, argv...)
	}
	s := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- the guide's own command
	s.Env, s.Dir = append(j.cmd(m, "", false).Env, "NFLTR_SHELL=/bin/sh"), m.home
	return s
}

// heldSession is a session a person keeps open: its stdin stays open.
type heldSession struct {
	p  *proc
	in io.WriteCloser
}

func (j *journey) held(m *journeyMachine, line string) *heldSession {
	j.t.Helper()
	c := j.shell(m, line, false)
	w, err := c.StdinPipe()
	if err != nil {
		j.t.Fatal(err)
	}
	return &heldSession{startProc(j.t, line, c), w}
}

// say types a line into the session and waits for the service's echo.
func (h *heldSession) say(t *testing.T, line string) {
	t.Helper()
	go func() { _, _ = io.WriteString(h.in, line+"\n") }()
	h.p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, line+"\n") })
}

// TestJourneyGuides are the demos a stranger does from the docs alone, each
// typed from its guide (guideRun).
func TestJourneyGuides(t *testing.T) {
	t.Parallel()
	t.Run("vendor-access", func(t *testing.T) { t.Parallel(); demoVendorAccess(t) })
	t.Run("organisation", func(t *testing.T) { t.Parallel(); organisationDemo(t) })
	t.Run("two-machines", func(t *testing.T) { t.Parallel(); demoTwoMachines(t) })
	t.Run("many-networks", func(t *testing.T) { t.Parallel(); demoManyNetworks(t) })
	t.Run("send", func(t *testing.T) { t.Parallel(); demoSend(t) })
	t.Run("ssh", func(t *testing.T) { t.Parallel(); demoSSH(t) })
	t.Run("own-relay", func(t *testing.T) { t.Parallel(); demoOwnRelay(t) })
	t.Run("home-service", func(t *testing.T) { t.Parallel(); demoHomeService(t) })
}

// demoVendorAccess: a customer lets a vendor's engineer reach one service
// for a while, sees the request, revokes with the session open, and reads
// the record. It starts from clean homes and a relay nobody enrolled at:
// the page's own commands make the two organisations, each in a relay
// account of its own, on real nfltr and nfltr-relay processes.
func demoVendorAccess(t *testing.T) {
	if os.Getenv("NFLTR_JOURNEY") != "1" {
		t.Skip("the out-of-the-box journey runs with NFLTR_JOURNEY=1 (make test-journey)")
	}
	r := newRelay(t, nil)
	r.firstFree = true
	r.start(t)
	j := journeyOn(t, r)
	vendor, engineer := j.machine("vendor", ""), j.machine("eng-1", "vendor")
	customer, site := j.machine("customer", ""), j.machine("site-1", "customer")
	console := serve(t, echo)

	g := j.guide("your-software-in-customer-networks.md", "vendor-access", map[string]string{
		"<the customer's invite>": `(nfltr-invite:[0-9A-Za-z_.-]+)`,
		"<request>":               `request (r-[0-9A-Za-z_-]+)`,
		"<their organisation id>": `reach it with: nfltr pipe --org (o-\S+)`,
		"<grant>":                 `approved: grant ([0-9a-f]+)`,
	})
	g.own = []string{
		"localhost:7001", "127.0.0.1:" + strconv.Itoa(console.port()), "127.0.0.1:8001", "127.0.0.1:0",
		"nfltr relay machines", nfltrtestbin.Relay(t) + " machines", "~/nfltr-relay", filepath.Join(r.dir, "relay"),
	}
	joinCode := func(out string) string { return regexp.MustCompile(`(?m)^nfltr-join-v1\.\S+`).FindString(out) }
	code := joinCode(g.run(vendor, "relay"))
	j.movedKeys(vendor, g.run(vendor, "vendor", code, "vendor", journeyPass, journeyPass, "n")) // the keys stay for the rotation below
	j.waitIssuer(vendor)
	g.run(engineer, "engineer", joinCode(g.run(vendor, "vendor")))
	code = joinCode(g.run(vendor, "relay"))
	j.movedKeys(customer, g.run(customer, "customer", code, journeyPass, journeyPass, "n"))
	j.waitIssuer(customer)
	g.run(site, "site-1", joinCode(g.run(vendor, "relay")))
	out := g.run(customer, "customer")
	if !regexp.MustCompile(`on the relay run nfltr relay machines code --data-dir <its data dir> --name site-1 --account m-\S+; `).MatchString(out) {
		t.Errorf("machines add on a relay that is not the customer's does not name the relay's command:\n%s", out)
	}
	g.run(site, "site-1", joinCode(out))
	g.start(site, "site-1", `site-1/console`)
	g.run(customer, "customer", journeyPass) // the invite
	early := j.pipeRefusal(engineer, "site-1/console")
	j.check("vendor-access: the engineer dials before asking", strings.Contains(early, "nfltr access request"), early)
	g.run(engineer, "engineer") // the request
	if out := g.run(customer, "customer"); !strings.Contains(out, "TICKET-4821") || !strings.Contains(out, "site-1/console") || !strings.Contains(out, "answers with nfltr access approve r-") {
		t.Fatalf("the customer does not see what is asked, why and how to answer:\n%s", out)
	}
	g.run(customer, "customer", "y") // the approval

	session := j.held(engineer, g.line(engineer, "engineer"))
	session.say(t, "status")
	forward := g.start(engineer, "engineer", `listening -> site-1/console on 127\.0\.0\.1:\d+`)
	local := regexp.MustCompile(`site-1/console on (127\.0\.0\.1:\d+)`).FindStringSubmatch(forward.output())[1]
	if got := echoOnce(t, local); got != "page\n" {
		t.Fatalf("through the forwarded port: %q\n%s", got, forward.output())
	}
	g.run(customer, "customer") // the revoke, the session open
	at := time.Now()
	if code := session.p.exitCode(t, 30*time.Second); code == 0 {
		t.Errorf("the revoked session ended with exit 0, as if whole:\n%s", session.p.output())
	}
	t.Logf("the open session ended %.1f s after the revoke", time.Since(at).Seconds())
	if got := echoOnce(t, local); got != "" {
		t.Errorf("the forwarded port still reaches the service after the revoke: %q", got)
	}
	j.refusalNamesRequest(j.pipeRefusal(engineer, "site-1/console", "--org", regexp.MustCompile(g.values["<their organisation id>"]).FindStringSubmatch(g.seen)[1]), "after the revoke")
	// A machine sends its record at most every 30 s (nfltr access help).
	cut := regexp.MustCompile(`site-1/console.*grant r-\S+ by owner@.* revoked `)
	for deadline := stalltest.NewDeadline(45 * time.Second); !deadline.Passed(); time.Sleep(time.Second) { //realclock: real nfltr and relay processes
		if out, _ := j.cmd(customer, "", false, "access", "log").CombinedOutput(); cut.Match(out) {
			break
		}
	}
	if out := g.run(customer, "customer"); !cut.MatchString(out) {
		t.Fatalf("the customer's record does not show the session, its grant, its approver and the revoke:\n%s", out)
	}
	g.done(37, 10*time.Minute)

	// The next visit: a new request with the same invite, after the revoke.
	again := j.guide("your-software-in-customer-networks.md", "vendor-again", g.values)
	again.seen = g.seen
	again.run(engineer, "engineer")
	again.run(customer, "customer", "y")
	session = j.held(engineer, again.line(engineer, "engineer"))
	session.say(t, "again")
	again.done(4, 5*time.Minute)

	// The customer rotates its root and sends the record file by hand:
	// nfltr org partner on the engineer's machine takes it with no relay
	// and names the next step, changes nothing run again, and nfltr org
	// status there lists the customer's organisation with that root.
	out, err := j.run("passphrase", customer, passphrases(3), true, "org", "rotate", "--recovery-key-file", recoveryKey(customer))
	file := regexp.MustCompile(`Send (\S+) to the organisations that work with this one`).FindStringSubmatch(out)
	if err != nil || file == nil || !strings.Contains(out, "nfltr org partner FILE on their machines takes the file with no relay") {
		t.Fatalf("nfltr org rotate names no record file to send and no command that takes it: %v\n%s", err, out)
	}
	took, err := j.run("typed", engineer, "", false, "org", "partner", file[1])
	key := regexp.MustCompile(`organisation (o-\S+): this machine now holds root key (\S+) \(rotate position \d+`).FindStringSubmatch(took)
	if err != nil || key == nil || !strings.Contains(took, "Next: nfltr org status shows it") {
		t.Fatalf("nfltr org partner does not say what the machine holds now and the next step: %v\n%s", err, took)
	}
	if out, err := j.run("typed", engineer, "", false, "org", "partner", file[1]); err != nil || !strings.Contains(out, "already holds root key "+key[2]) || !strings.Contains(out, "nothing was changed") {
		t.Fatalf("nfltr org partner run again with the same file: %v\n%s", err, out)
	}
	if out, _ := j.cmd(engineer, "", false, "org", "status").CombinedOutput(); !strings.Contains(string(out), "  "+key[1]+"  root key "+key[2]+", rotate position ") {
		t.Fatalf("nfltr org status on the engineer's machine does not list the customer's organisation under the root taken:\n%s", out)
	}
	if out, _ := j.cmd(customer, "", false, "org", "status").CombinedOutput(); !strings.Contains(string(out), "root key "+key[2]) {
		t.Fatalf("the root key nfltr org partner printed is not the one nfltr org status shows on the customer's machine:\n%s", out)
	}
}

// echoOnce sends one line to the echo service behind addr and returns what
// came back: "" when the connection was refused or cut.
func echoOnce(t *testing.T, addr string) string {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = stalltest.SetDeadline(c, 30*time.Second)
	_, _ = io.WriteString(c, "page\n")
	got, _ := bufio.NewReader(c).ReadString('\n')
	return got
}

// organisationDemo is demoOrganisation with every machine a home on this
// host.
func organisationDemo(t *testing.T) {
	if os.Getenv("NFLTR_JOURNEY") != "1" {
		t.Skip("the out-of-the-box journey runs with NFLTR_JOURNEY=1 (make test-journey)")
	}
	idp := idptest.New("ana@example.com")
	t.Cleanup(idp.Close)
	r := newRelay(t, []string{"SECURITY_SIGN_IN_ISSUER=" + idp.URL, "SECURITY_SIGN_IN_CLIENT_ID=nfltr"}) // it names who signs people in, as nfltr.xyz does
	r.firstFree = true                                                                                   // home is the relay's admin machine: its codes and invites carry the relay's
	r.start(t)
	pg, wiki := serve(t, echo), serve(t, echo)
	demoOrganisation(t, journeyOn(t, r), []string{"localhost:5432", "127.0.0.1:" + strconv.Itoa(pg.port()), "localhost:3000", "127.0.0.1:" + strconv.Itoa(wiki.port())})
}

// demoOrganisation: the guide a person joins an organisation by: an
// organisation made at the first sign-in, a server added by code, one
// person invited to one of its two services, who joins, reaches it, is
// refused the other, and is removed: the open session ends and the next
// one is refused. own: old, new of what is the reader's own (their ports).
func demoOrganisation(t *testing.T, j *journey, own []string) {
	const page = "join-an-organisation.md"
	home, db, ana := j.machine("home", ""), j.machine("db-1", "home"), j.machine("ana-laptop", "home")
	g := j.guide(page, "organisation", nil)
	g.own = own
	if cmd := g.take("home"); cmd != "nfltr login" {
		t.Fatalf("the page starts with %s, want nfltr login", cmd)
	}
	hand := 19
	if j.boxes == nil {
		j.joinFirst(home) // on a relay of one's own, the operator's first code
	} else {
		j.boxes.serves(t, db, "127.0.0.1:5432", "127.0.0.1:3000")
		j.boxOwner(home)
		hand++ // that nfltr up
	}
	g.addMachine(home, "home", db, "db-1")
	g.start(db, "db-1", `db-1/pg`)
	g.start(db, "db-1", `db-1/wiki`)
	invited := g.run(home, "home", "y", journeyPass) // the first rule goes with the invite
	invite := regexp.MustCompile(`(?m)^invite .*$`).FindString(invited)
	if invite == "" || strings.Contains(invited, "Note: ") {
		t.Fatalf("nfltr people invite printed no invite, or says ana may use more than db-1/pg:\n%s", invited)
	}
	if out := g.run(ana, "ana-laptop", invite); !strings.Contains(out, "as ana@example.com") || strings.Contains(out, "this login made none") {
		t.Fatalf("ana did not join as ana@example.com, or was told of another organisation:\n%s", out)
	}
	session := j.held(ana, g.line(ana, "ana-laptop"))
	session.say(t, "select 1")
	g.refused(ana, "ana-laptop") // the wiki, served and not allowed
	// Only what the rule names: the owner's own machine has no rule left.
	if out := j.pipeRefusal(home, "db-1/pg"); !strings.Contains(out, "e2ee_client_refused") {
		t.Errorf("home reached db-1/pg with no rule:\n%s", out)
	}
	if out := g.run(home, "home"); !regexp.MustCompile(`(?m)^ana@example\.com +member `).MatchString(out) {
		t.Fatalf("people list shows no member ana:\n%s", out)
	}
	// ana's refused try at the wiki is in the log too.
	logged := regexp.MustCompile(`db-1/pg +ana@example\.com`)
	for deadline := stalltest.NewDeadline(45 * time.Second); !deadline.Passed(); time.Sleep(time.Second) { //realclock: real nfltr and relay processes
		if out, _ := j.cmd(home, "", false, "access", "log").CombinedOutput(); logged.Match(out) {
			break
		}
	}
	if out := g.run(home, "home"); !logged.MatchString(out) {
		t.Fatalf("the access log does not show ana's session:\n%s", out)
	}
	session.say(t, "select 2")       // still open
	g.run(home, "home", journeyPass) // ana is out
	if code := session.p.exitCode(t, 30*time.Second); code == 0 {
		t.Errorf("the removed person's session ended with exit 0, as if whole:\n%s", session.p.output())
	}
	g.refused(ana, "ana-laptop") // and stays out
	if out, _ := j.cmd(home, "", false, "people", "list").CombinedOutput(); !regexp.MustCompile(`(?m)^ana@example\.com +removed on \d{4}-\d\d-\d\d$`).Match(out) {
		t.Fatalf("people list shows ana still in:\n%s", out)
	}
	g.done(hand, 15*time.Minute)
}

// boxOwner makes home, a container, the first machine of the relay and of an
// organisation of its own, with nfltr up in a terminal: nothing runs a
// service in a container.
func (j *journey) boxOwner(home *journeyMachine) {
	j.t.Helper()
	code := j.boxes.firstCode(j.t)
	out, err := j.runTyped("machine", home, code+"\n"+home.name+"\n"+j.pass(2)+"n\n", "join")
	if err != nil || !strings.Contains(out, "Next: leave nfltr up ") {
		j.t.Fatalf("nfltr join with the relay's first code: %v, want the organisation made and nfltr up named, as nothing runs a service here:\n%s", err, out)
	}
	j.record("passphrase", home, "(the root's passphrase, new and again, at the join's prompt)", "")
	j.movedKeys(home, out)
	j.guide("join-an-organisation.md", "organisation-foreground", nil).start(home, "home", "org issuer: serving")
	j.waitIssuer(home)
}

// loginNoOrg is nfltr login --no-org on m, the relay's admin machine: on a
// relay of one's own, by the operator's first code.
func (j *journey) loginNoOrg(m *journeyMachine) {
	j.t.Helper()
	admin := filepath.Join(j.r.dir, "relay", "admin-enrol-code")
	first, err := exec.Command(nfltrtestbin.Relay(j.t), "machines", "code", "--data-dir", filepath.Dir(admin), "--code-file", admin).Output() // #nosec G204 -- the pinned relay
	if err != nil {
		j.t.Fatalf("nfltr-relay machines code --code-file %s: %v", admin, err)
	}
	if out, err := j.run("sign-in", m, "", false, "login", "--no-org", "--machine", m.name, "--relay", "127.0.0.1:"+strconv.Itoa(j.r.port),
		"--proxy-url", "https://"+j.r.httpAddr(), "--cert-sha256", j.r.pin, "--code-file", writeFile(j.t, m.home, "relay.code", string(bytes.TrimSpace(first)))); err != nil {
		j.t.Fatalf("nfltr login --no-org on %s: %v\n%s", m.name, err, out)
	}
}

// demoTwoMachines: the tutorial a person joins an organisation by: made on
// one machine, joined with one code by a machine that never signed in
// anywhere (make smoke-test-docs-examples runs the page too, on machines
// enrolled at the relay before it starts), then a session by name.
func demoTwoMachines(t *testing.T) {
	if os.Getenv("NFLTR_JOURNEY") != "1" {
		t.Skip("the out-of-the-box journey runs with NFLTR_JOURNEY=1 (make test-journey)")
	}
	r := newRelay(t, nil)
	r.firstFree = true // home-server is the relay's admin machine: its code carries the relay's
	r.start(t)
	j := journeyOn(t, r)
	home, laptop := j.machine("home-server", ""), j.machine("work-laptop", "home-server")
	g := j.guide("organisation-two-machines.md", "two-machines", nil)
	if cmd := g.take("home-server"); cmd != "nfltr login" {
		t.Fatalf("the page starts with %s, want nfltr login", cmd)
	}
	j.joinFirst(home) // on a relay of one's own, the operator's first code
	if _, err := os.Stat(filepath.Join(filepath.Dir(laptop.config), "machine.key")); !os.IsNotExist(err) {
		t.Fatalf("work-laptop is not a clean machine: %v", err)
	}
	g.addMachine(home, "home-server", laptop, "work-laptop")
	if !strings.Contains(g.seen, "enrolled as work-laptop") {
		t.Fatalf("nfltr join did not enrol work-laptop:\n%s", g.seen)
	}
	g.start(laptop, "work-laptop", `work-laptop/hello`)
	if out := g.run(home, "home-server"); !strings.Contains(out, "hello from work-laptop") {
		t.Fatalf("no session by name:\n%s", out)
	}
	// From nothing. It was 8 while the page began after the sign-in and the
	// recovery keys went uncounted: 10 counted as now.
	g.done(9, 5*time.Minute)
}

// demoManyNetworks: agents at sites and the organisation's cloud: a site
// enrolled by a member sends data to a group's ingest service and a file to
// the cloud's inbox, the cloud reaches it by name and by label, and it is
// revoked; a site is refused what no rule gives it.
func demoManyNetworks(t *testing.T) {
	if os.Getenv("NFLTR_JOURNEY") != "1" {
		t.Skip("the out-of-the-box journey runs with NFLTR_JOURNEY=1 (make test-journey)")
	}
	for _, p := range []string{"curl", "jq"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Fatalf("the guide's labelled set needs %s: %v", p, err)
		}
	}
	const page = "agents-in-many-networks.md"
	idp := idptest.New("fleet@example.com")
	t.Cleanup(idp.Close)
	r := newRelay(t, nil)
	r.firstFree = true // home is the relay's admin machine: its codes and invites carry the relay's
	r.start(t)
	j := journeyOn(t, r)
	home, cloud, enrol, plant := j.machine("home", ""), j.machine("cloud-1", "home"), j.machine("enrol-1", "home"), j.machine("plant-7", "home")
	// The reader's own programs: each answers what it received.
	stored := func(as string) func(net.Conn) {
		return func(c net.Conn) {
			b, _ := io.ReadAll(c)
			_, _ = fmt.Fprintf(c, "%s %s", as, b)
		}
	}
	ingest, control := serve(t, stored("stored")), serve(t, stored("done"))
	g := j.guide(page, "many-networks", nil)
	g.own = []string{"localhost:8080", "127.0.0.1:" + strconv.Itoa(ingest.port()), "127.0.0.1:9000", "127.0.0.1:0",
		"https://accounts.google.com", idp.URL, "1234.apps.googleusercontent.com", "nfltr"}
	if cmd := g.take("home"); cmd != "nfltr login --no-org" {
		t.Fatalf("the guide starts with %s, want nfltr login --no-org", cmd)
	}
	j.loginNoOrg(home)
	g.run(home, "home", journeyPass, journeyPass, "n") // the organisation, its root's passphrase twice, the recovery keys moved later
	j.waitIssuer(home)
	for range 3 {
		g.run(home, "home", journeyPass) // the rules
	}
	code := j.carriedCode(g.run(home, "home"), cloud, cloud.account, true)
	invite := regexp.MustCompile(`(?m)^invite .*$`).FindString(g.run(home, "home", journeyPass))
	if invite == "" {
		t.Fatalf("nfltr people invite printed no invite:\n%s", g.seen)
	}
	g.run(cloud, "cloud-1", code)
	g.run(enrol, "enrol-1", invite)
	g.addMachine(enrol, "enrol-1", plant, "plant-7")

	served := g.start(cloud, "cloud-1", `cloud/ingest`)
	ingestLine := g.next
	if out := g.run(plant, "plant-7"); !strings.Contains(out, `stored {"temp_c":21.5}`) {
		t.Fatalf("the ingest's answer did not come back:\n%s", out)
	}
	forward := g.start(plant, "plant-7", `on 127\.0\.0\.1:\d+`)
	c, err := net.Dial("tcp", regexp.MustCompile(`on (127\.0\.0\.1:\d+)`).FindStringSubmatch(forward.output())[1])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	_, _ = io.WriteString(c, "batch 2")
	_ = c.(*net.TCPConn).CloseWrite()
	if b, err := io.ReadAll(c); string(b) != "stored batch 2" {
		t.Fatalf("through the forward: %q, %v\n%s", b, err, forward.output())
	}

	g.run(cloud, "cloud-1")                                                                                // the inbox, which the installed service starts within 5 s, as it says
	for deadline := stalltest.NewDeadline(30 * time.Second); !deadline.Passed(); time.Sleep(time.Second) { //realclock: real nfltr and relay processes
		if out, _ := j.cmd(plant, "", false, "services").CombinedOutput(); strings.Contains(string(out), "cloud-1/inbox") {
			break
		}
	}
	writeFile(t, plant.home, "readings.csv", "1,21.5\n")
	g.run(plant, "plant-7")
	if got := readFile(filepath.Join(cloud.home, "Downloads", "nfltr", "readings.csv")); got != "1,21.5\n" {
		t.Fatalf("readings.csv landed as %q", got)
	}

	// The page's own files, its ports and relay the test's.
	writeFile(t, plant.home, "plant-7.yaml", strings.Replace(guideBlock(t, page, "yaml", "agent: plant-7"), "9100", strconv.Itoa(control.port()), 1))
	writeFile(t, cloud.home, "each-press.sh", strings.Replace(guideBlock(t, page, "bash", "selector%5Btype%5D"), "https://nfltr.xyz", "https://"+r.httpAddr(), 1))
	writeFile(t, cloud.home, ".curlrc", "insecure\n") // the test relay's certificate is its own
	g.start(plant, "plant-7", `plant-7/control`)
	const flushed = `done {"action":"flush"}`
	if out := g.run(cloud, "cloud-1"); !strings.Contains(out, flushed) {
		t.Fatalf("plant-7 did not answer by name:\n%s", out)
	}
	if out := g.run(cloud, "cloud-1"); strings.Count(out, flushed) != 1 || strings.Contains(out, "not reached") {
		t.Fatalf("the labelled set is not plant-7 alone:\n%s", out)
	}

	// The page's nfltr up file for the same service, in place of the serve.
	served.kill()
	up := writeFile(t, cloud.home, "ingest.yaml", strings.Replace(guideBlock(t, page, "yaml", "agent: ingest"), "8080", strconv.Itoa(ingest.port()), 1))
	p := startProc(t, "nfltr up -c ingest.yaml", j.cmd(cloud, "", false, "up", "-c", up))
	p.waitFor(t, 60*time.Second, func(out string) bool { return strings.Contains(out, "cloud/ingest") })
	if out, err := j.shell(plant, g.lines[ingestLine].cmd, false).CombinedOutput(); err != nil || !strings.Contains(string(out), "stored ") {
		t.Fatalf("cloud/ingest from the page's nfltr up file: %v\n%s", err, out)
	}

	// What the guide says is refused: a service no rule names, an offline
	// machine (exit 3, its reason), a site's code for any machine (its own
	// code named no power), and a member's code for another group.
	if out := j.pipeRefusal(enrol, "plant-7/control"); !strings.Contains(out, "e2ee_client_refused") {
		t.Errorf("a site reached a site's service with no rule:\n%s", out)
	}
	if out := j.pipeRefusal(cloud, "enrol-1/control"); !strings.Contains(out, "not_found") {
		t.Errorf("a machine that serves nothing: want not_found:\n%s", out)
	}
	for _, c := range []struct {
		m           *journeyMachine
		group, want string
	}{
		{plant, "sites", "this machine adds no machine: the code it joined with named no enrol power"},
		{enrol, "cloud", "this machine is not in group cloud itself (its groups: sites)"},
	} {
		if out, err := j.cmd(c.m, "", false, "machines", "add", "rogue", "--group", c.group).CombinedOutput(); err == nil || !strings.Contains(string(out), c.want) {
			t.Errorf("%s's code for the group %s: %v, want %q:\n%s", c.m.name, c.group, err, c.want, out)
		} else {
			t.Logf("%s", out)
		}
	}
	// Nor does a site revoke the machine of its own person that added it.
	member, err := orgmachine.Open(orgmachine.Dir(filepath.Dir(enrol.config)))
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := member.Current()
	if out, err := j.cmd(plant, "", false, "machines", "revoke", cert.Subject.CommonName).CombinedOutput(); err == nil || !strings.Contains(string(out), "this machine revokes no other machine: the code it joined with named no manage-own power (it may: nothing)") {
		t.Errorf("a site's revoke of %s, the machine that added it: %v, want a refusal naming the power:\n%s", cert.Subject.CommonName, err, out)
	} else {
		t.Logf("%s", out)
	}
	if out, err := j.cmd(plant, "", false, "machines", "revoke", "cloud-1").CombinedOutput(); err == nil || !strings.Contains(string(out), "cloud-1") {
		t.Errorf("a site's revoke of the cloud's machine: %v, want a refusal naming it:\n%s", err, out)
	} else {
		t.Logf("%s", out)
	}

	g.run(enrol, "enrol-1") // plant-7 is out
	t.Logf("%s", j.pipeRefusal(plant, "cloud/ingest"))

	// What the relay's refusal of a machine without the admin power says to
	// do: a code for a new name that names the power, then nfltr logout and
	// nfltr join on the machine (nfltr join alone keeps the enrolment it has).
	again := *cloud
	again.name = "cloud-2"
	out, err := j.cmd(home, "", false, "machines", "add", again.name, "--group", "cloud", "--may", "admin", "--yes").CombinedOutput()
	if err != nil {
		t.Fatalf("a code for %s that names admin: %v\n%s", again.name, err, out)
	}
	carried := j.carriedCode(string(out), &again, cloud.account, true)
	if out, err := j.cmd(cloud, carried+"\n", false, "join", "--code-file", "-").CombinedOutput(); !strings.Contains(string(out), "kept this machine's organisation enrolment (cloud-1") {
		t.Errorf("nfltr join on a machine still enrolled: %v, want the enrolment kept:\n%s", err, out)
	}
	if out, err := j.cmd(cloud, "", false, "logout").CombinedOutput(); err != nil {
		t.Fatalf("nfltr logout: %v\n%s", err, out)
	}
	if out, err := j.cmd(&again, carried+"\n", false, "join", "--code-file", "-").CombinedOutput(); err != nil || !strings.Contains(string(out), "enrolled as cloud-2") || !strings.Contains(string(out), "may administer the organisation") {
		t.Errorf("the machine joins again as cloud-2: %v\n%s", err, out)
	}
	g.done(30, 15*time.Minute) // 29 before nfltr org init asked whether the recovery keys are safe
}

// guideBlock is the one untagged block of web/docs/guides/page in lang
// that contains has.
func guideBlock(t *testing.T, page, lang, has string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("../../../../..", "web", "docs", "guides", page)) // #nosec G304 -- the repository's own guide
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, m := range regexp.MustCompile("(?ms)^```"+lang+"\n(.*?)^```$").FindAllStringSubmatch(string(b), -1) {
		if strings.Contains(m[1], has) {
			found = append(found, m[1])
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s: %d %s blocks with %q, want one", page, len(found), lang, has)
	}
	return found[0]
}

// demoSend: a file from one machine to another, no account on either.
func demoSend(t *testing.T) {
	j := journeyOn(t, demoShareRelay(t))
	laptop, other := j.machine("laptop", ""), j.machine("other", "")
	writeFile(t, laptop.home, "report.pdf", "Q3 numbers: 42\n")
	g := j.guide("send-without-an-account.md", "send", map[string]string{"<code>": `(?m)^Code: (\S+)`})
	g.install("send-without-an-account.md", laptop, other)
	send := g.start(laptop, "laptop", `(?m)^Code: \S+`)
	g.typed(other, "the code, carried to the other machine")
	g.run(other, "other", "y")
	if got := readFile(filepath.Join(other.home, "report.pdf")); got != "Q3 numbers: 42\n" {
		t.Fatalf("report.pdf landed as %q", got)
	}
	if code := send.exitCode(t, 30*time.Second); code != 0 {
		t.Fatalf("nfltr send: exit %d\n%s", code, send.output())
	}
	for _, m := range []*journeyMachine{laptop, other} {
		if _, err := os.Stat(filepath.Join(filepath.Dir(m.config), "machine.key")); !os.IsNotExist(err) {
			t.Errorf("%s was enrolled (%v): the demo needs no account", m.name, err)
		}
	}
	// Foot-gun: the code again; the refusal names what to run.
	out, err := j.cmd(other, "", false, "receive", "--yes", regexp.MustCompile(g.values["<code>"]).FindStringSubmatch(send.output())[1]).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "nfltr send") {
		t.Errorf("a used code: %v, want a refusal naming nfltr send:\n%s", err, out)
	}
	g.done(8, 5*time.Minute)
}

// demoShareRelay is a relay that carries shares, as nfltr.xyz does.
func demoShareRelay(t *testing.T) *relay {
	t.Helper()
	if os.Getenv("NFLTR_JOURNEY") != "1" {
		t.Skip("the out-of-the-box journey runs with NFLTR_JOURNEY=1 (make test-journey)")
	}
	r := startNF1Relay(t, "ANON_SHARE_ENABLED=true", "NF1_ANON_ENABLED=true", "NF1_WEBSOCKET=true")
	// The relay list of the released nfltr is nfltr.xyz's; the test's names r.
	r.extra = append(r.extra, "NFLTR_TEST_RELAY_LIST="+r.httpAddr())
	return r
}

// demoSSH: one person's organisation, a second machine, the rule that
// names the laptop for build-box's ssh service (the rule that gives a
// shell there) and ssh to it over nfltr pipe. No SSH key is made, shown or
// copied: build-box logs in the caller its own TLS verified.
func demoSSH(t *testing.T) {
	j := newJourney(t)
	j.touchID = runtime.GOOS == "darwin"
	j.fakeSSH()
	laptop, box := j.machine("laptop", "admin"), j.machine("build-box", "admin")
	const page = "ssh-behind-nat.md"
	g := j.guide(page, "ssh", nil)
	g.install("00-getting-started.md", laptop, box)
	g.login(laptop, "laptop")
	g.addMachine(laptop, "laptop", box, "build-box")
	if j.touchID {
		g.run(laptop, "laptop") // the rule: Touch ID
	} else {
		g.run(laptop, "laptop", journeyPass) // the rule: the root's passphrase
	}
	// build-box has no authorized_keys file: it serves, and says who gets a
	// shell and the command that lets a machine in.
	served := g.start(box, "build-box", `SERVICE\s+TYPE[\s\S]*build-box/ssh`)
	j.check("ssh: nfltr serve --ssh names who gets a shell and the rule's command",
		strings.Contains(served.output(), "nfltr access allow <client> build-box/ssh") && strings.Contains(served.output(), "no key in authorized_keys"), served.output())
	out, ended := g.runFor(20*time.Second, laptop, "laptop") // its stdin open, as at a terminal
	j.check("ssh: nfltr ssh ends with its command", ended, out)
	if !strings.Contains(out, "hello from ") {
		t.Fatalf("nfltr ssh ran no command on build-box:\n%s", out)
	}
	g.done(13, 15*time.Minute)

	// The guide's other ends, none a hand step of the demo. ssh is the
	// demo's last command again, its stdin ended.
	ssh := func() (string, error) {
		b, err := j.shell(laptop, g.lines[len(g.lines)-1].cmd, false).CombinedOutput()
		return string(b), err
	}
	// until runs ssh until ok says its end is the one awaited (a rule
	// reaches build-box within 30 s).
	until := func(what string, ok func(string, error) bool) string {
		t.Helper()
		for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(time.Second) { //realclock: real nfltr and relay processes
			out, err := ssh()
			if ok(out, err) {
				return out
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: nfltr ssh still ends with %v:\n%s", what, err, tail(out, 15))
			}
		}
	}
	access := func(verb string, rule ...string) {
		t.Helper()
		if out, err := j.cmd(laptop, j.pass(1), true, append([]string{"access", verb}, rule...)...).CombinedOutput(); err != nil {
			t.Fatalf("nfltr access %s %s: %v\n%s", verb, strings.Join(rule, " "), err, out)
		}
	}
	hello := func(out string, err error) bool { return err == nil && strings.Contains(out, "hello from ") }

	// The page's lead: the machine saved, then plain ssh, as typed there.
	guide, err := os.ReadFile(filepath.Join("../../../../..", "web", "docs", "guides", page)) // #nosec G304 -- the repository's own guide
	if err != nil {
		t.Fatal(err)
	}
	plain := func(cmd string) (string, error) {
		t.Helper()
		if !strings.Contains(string(guide), "\n$ "+cmd+"\n") {
			t.Fatalf("%s no longer has the command %q", page, cmd)
		}
		b, err := j.shell(laptop, cmd, false).CombinedOutput()
		return string(b), err
	}
	const add, byName = "nfltr ssh add build-box build-box/ssh", "ssh build-box 'echo hello from $(hostname)'"
	saved, err := plain(add)
	j.check("ssh: nfltr ssh add saves the machine", err == nil && strings.Contains(saved, "Next: ssh build-box"), saved)
	named, err := plain(byName)
	j.check("ssh: plain ssh then opens it by name", hello(named, err), named)

	// The rule removed while a shell is open, the first rule (all all/*)
	// still there: the open shell ends, and the next login reaches the
	// service, gets no shell and is told the rule's command.
	live := j.held(laptop, "nfltr ssh build-box/ssh")
	go func() { _, _ = io.WriteString(live.in, "echo held-$((40+2))\n") }()
	live.p.waitFor(t, 60*time.Second, func(out string) bool { return strings.Contains(out, "held-42") })
	access("remove", "laptop", "build-box/ssh")
	code := live.p.exitCode(t, 90*time.Second)
	j.check("ssh: a shell ends when its rule is removed", code != 0, fmt.Sprintf("exit %d\n%s", code, tail(live.p.output(), 15)))
	denied := until("after the rule's removal", func(out string, err error) bool {
		return err != nil && strings.Contains(out, "Permission denied (publickey")
	})
	j.check("ssh: the first rule alone opens the service and gives no shell, and nfltr ssh names the rule's command",
		strings.Contains(denied, `"event":"open"`) && strings.Contains(denied, "build-box gives laptop no shell") && strings.Contains(denied, "\n  nfltr access allow laptop build-box/ssh\n"), denied)

	named, err = plain(byName)
	j.check("ssh: plain ssh is refused after the revoke, and is told the rule's command",
		err != nil && strings.Contains(named, "\n  nfltr access allow laptop build-box/ssh\n"), named)

	// A key beside it: the laptop's public key in build-box's
	// authorized_keys logs in with no rule naming the laptop, at the next
	// login (build-box started with no such file).
	if out, err := j.shell(laptop, "ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519", false).CombinedOutput(); err != nil {
		t.Fatalf("a key pair on the laptop: %v\n%s", err, out)
	}
	pub, err := os.ReadFile(filepath.Join(laptop.home, ".ssh", "id_ed25519.pub")) // #nosec G304 -- the test's own key
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(box.home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(box.home, ".ssh"), "authorized_keys", string(pub))
	byKey, err := ssh()
	j.check("ssh: a key in authorized_keys logs in with no rule naming the machine", hello(byKey, err), byKey)

	// The first rule removed too: nfltr ssh is refused before SSH, key or
	// no key, and names the rule's command, which lets it in again.
	access("remove", "--yes", "all", "all/*")
	refused := until("after the first rule's removal", func(out string, err error) bool { return err != nil && strings.Contains(out, "e2ee_client_refused") })
	j.check("ssh: a machine no rule admits is told nfltr access allow", strings.Contains(refused, "nfltr access allow <who> build-box/ssh"), refused)
	named, err = plain(byName)
	j.check("ssh: plain ssh is refused before SSH too, and is told the rule's command",
		err != nil && strings.Contains(named, "nfltr access allow <who> build-box/ssh"), named)
	access("allow", "laptop", "build-box/ssh")
	until("after nfltr access allow", hello)
	named, err = plain(byName)
	j.check("ssh: plain ssh opens it again after nfltr access allow", hello(named, err), named)
}

// fakeSSH puts an ssh and an ssh-keygen first on PATH that take their files
// from $HOME, as they do for a person: both read the passwd home, the
// tester's.
func (j *journey) fakeSSH() {
	real, err := exec.LookPath("ssh")
	if err != nil {
		j.t.Skip("no ssh client")
	}
	// In a config file, so that nfltr ssh's own options win.
	config := writeFile(j.t, j.fake, "ssh_config", "IdentitiesOnly yes\nIdentityFile ${HOME}/.ssh/id_ed25519\nUserKnownHostsFile ${HOME}/.ssh/known_hosts\n")
	// The person's own ~/.ssh/config first, as ssh reads it.
	script := "#!/bin/sh\n{ printf 'Include \"%s\"\\n' \"$HOME/.ssh/config\"; cat '" + config + "'; } >\"$HOME/.ssh_config_test\"\n" +
		"exec '" + real + "' -F \"$HOME/.ssh_config_test\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(j.fake, "ssh"), []byte(script), 0o700); err != nil { // #nosec G306 -- the test's own script
		j.t.Fatal(err)
	}
	// ssh-keygen makes the passwd home's ~/.ssh (mode 700) when it is
	// missing, so a guide types no mkdir; here it makes $HOME's.
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		j.t.Skip("no ssh-keygen")
	}
	script = "#!/bin/sh\nmkdir -p -m 700 \"$HOME/.ssh\"\nexec '" + keygen + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(j.fake, "ssh-keygen"), []byte(script), 0o700); err != nil { // #nosec G306 -- the test's own script
		j.t.Fatal(err)
	}
}

// demoHomeService: a web page on one machine, a local port on another. The
// page's server and the client that reads it are the person's own, so the
// harness's (guideRun): the guide's stand-ins for them are no hand step of
// nfltr's.
func demoHomeService(t *testing.T) {
	j := newJourney(t)
	home, laptop := j.machine("home-server", "admin"), j.machine("laptop", "admin")
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hello from home\n") }))
	t.Cleanup(web.Close)
	j.record("harness", home, "(the person's own service: a page on "+web.Listener.Addr().String()+")", "")
	g := j.guide("home-service.md", "home-service", nil)
	g.install("00-getting-started.md", home, laptop)
	g.login(home, "home-server")
	// Foot-gun: the laptop reaches for the service before it joined; the
	// refusal names the way in for a further machine, not only nfltr login.
	j.record("refused", laptop, "nfltr forward home-server/web --listen 127.0.0.1:0", "")
	early, err := j.cmd(laptop, "", false, "forward", "home-server/web", "--listen", "127.0.0.1:0").CombinedOutput()
	if err == nil || !strings.Contains(string(early), "nfltr machines add <name>") || !strings.Contains(string(early), "nfltr join here") {
		t.Errorf("nfltr forward on a machine not enrolled yet: %v, want a refusal naming nfltr machines add <name> and nfltr join:\n%s", err, early)
	}
	g.addMachine(home, "home-server", laptop, "laptop")
	g.own = []string{"localhost:8080", web.Listener.Addr().String(), "127.0.0.1:18080", "127.0.0.1:0"}
	g.start(home, "home-server", `home-server/web`)
	forward := g.start(laptop, "laptop", `on 127\.0\.0\.1:\d+`)
	at := regexp.MustCompile(`on (127\.0\.0\.1:\d+)`).FindStringSubmatch(forward.output())[1]
	j.record("harness", laptop, "(the person's own client: GET http://"+at+"/)", "")
	// Each read is a connection of its own, as after a reload: an open one
	// would hide that the next is refused.
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	page := func() string {
		resp, err := client.Get("http://" + at + "/")
		if err != nil {
			return "no page: " + err.Error()
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	// becomes waits until the page is (or is not) there: a rule reaches the
	// serving machine within 30 seconds.
	becomes := func(when string, there bool) {
		t.Helper()
		got := ""
		for deadline := stalltest.NewDeadline(30 * time.Second); !deadline.Passed(); time.Sleep(200 * time.Millisecond) { //realclock: real nfltr and relay processes
			if got = page(); (got == "hello from home\n") == there {
				return
			}
		}
		t.Fatalf("%s, the page through the forward: %q, want it there: %v\n%s", when, got, there, forward.output())
	}
	if got := page(); got != "hello from home\n" {
		t.Fatalf("the page through the forward: %q\n%s", got, forward.output())
	}
	logged := regexp.MustCompile(`home-server/web .*\(laptop\).* by rule `)
	for deadline := stalltest.NewDeadline(45 * time.Second); !deadline.Passed(); time.Sleep(time.Second) { //realclock: real nfltr and relay processes
		if out, _ := j.cmd(home, "", false, "access", "log").CombinedOutput(); logged.Match(out) {
			break
		}
	}
	if out := g.run(home, "home-server"); !logged.MatchString(out) {
		t.Fatalf("the access log does not show the laptop's session and its rule:\n%s", out)
	}
	g.run(home, "home-server", "y", journeyPass)
	becomes("after the rule was removed", false)
	forward.waitFor(t, 10*time.Second, func(out string) bool { return strings.Contains(out, "e2ee_client_refused") }) // written after the client was cut
	g.run(home, "home-server", journeyPass)
	becomes("after the laptop was allowed", true)
	g.done(17, 10*time.Minute)
}

// demoOwnRelay: an organisation on a relay of one's own, from the relay's
// guide to the changes its owner makes later in the organisations guide.
// The relay's two codes enrol the first machine and one more, under the
// names the page uses; a person who joined by an invite passes her access
// on to a colleague and to a command; the root is rotated, and her laptop,
// which serves nothing, reaches the service again; a recovery key is
// replaced; a machine is revoked. The organisation's own steps (its first
// login, the server, the invite) are demoOrganisation's, the harness's here.
func demoOwnRelay(t *testing.T) {
	if os.Getenv("NFLTR_JOURNEY") != "1" {
		t.Skip("the out-of-the-box journey runs with NFLTR_JOURNEY=1 (make test-journey)")
	}
	idp := idptest.New("ana@example.com")
	t.Cleanup(idp.Close)
	r := newRelay(t, []string{"SECURITY_SIGN_IN_ISSUER=" + idp.URL, "SECURITY_SIGN_IN_CLIENT_ID=nfltr"})
	r.firstFree = true
	r.start(t)
	j := journeyOn(t, r)
	home, laptop, db, ana, ben := j.machine("home", ""), j.machine("laptop", "home"), j.machine("db-1", "home"), j.machine("ana-laptop", "home"), j.machine("ben-laptop", "home")
	pg := serve(t, echo)

	// The relay's codes: join asks the first machine its name, and names
	// the second as its code does.
	joinCode := regexp.MustCompile(`(?m)^nfltr-join-v1\.\S+`)
	relay := j.guide("own-relay.md", "own-relay", nil)
	relay.own = []string{"sudo -u nfltr-relay nfltr relay", nfltrtestbin.Relay(t), "/var/lib/nfltr-relay", filepath.Join(r.dir, "relay")}
	out, err := j.runTyped("machine", home, joinCode.FindString(relay.run(home, "relay"))+"\n"+home.name+"\n"+j.pass(2)+"n\n", "join")
	if err != nil {
		t.Fatalf("nfltr join with the relay's first code: %v\n%s", err, out)
	}
	j.movedKeys(home, out)
	j.waitIssuer(home)
	if out, err := j.runTyped("machine", laptop, joinCode.FindString(relay.run(home, "relay"))+"\n", "join"); err != nil || !strings.Contains(out, "(laptop)") {
		t.Fatalf("nfltr join with the page's second code: %v, want the machine enrolled as laptop\n%s", err, out)
	}
	relay.done(6, 5*time.Minute)

	j.addMachine(home, db)
	j.addMachine(home, ben)
	p := startProc(t, "serve pg", j.cmd(db, "", false, "serve", "pg", "--forward", "127.0.0.1:"+strconv.Itoa(pg.port())))
	p.waitFor(t, 60*time.Second, func(out string) bool { return strings.Contains(out, "db-1/pg") })
	invited, err := j.run("passphrase", home, "y\n"+journeyPass+"\n", true, "people", "invite", "ana@example.com", "--allow", "db-1/pg")
	invite := regexp.MustCompile(`(?m)^invite .*$`).FindString(invited)
	if err != nil || invite == "" {
		t.Fatalf("nfltr people invite: %v\n%s", err, invited)
	}
	if out, err := j.run("sign-in", ana, invite+"\n", true, "login", "--join", "-"); err != nil || !strings.Contains(out, "Next: nfltr services lists what is online") {
		t.Fatalf("ana's join: %v, want what she can do next\n%s", err, out)
	}

	const page = "organisations.md"
	pass := j.guide(page, "pass-on", map[string]string{"<the pass>": `access take (nfltr-pass1\.\S+)`})
	pass.run(home, "home", journeyPass)
	if out := pass.run(ana, "ana-laptop"); !strings.Contains(out, "ben-laptop may use db-1/pg until ") {
		t.Fatalf("the pass:\n%s", out)
	}
	pass.run(ben, "ben-laptop")
	if why := j.pipe(ben, "db-1/pg", false); why != "" {
		t.Fatalf("ben, on ana's pass: %s", why)
	}
	report := "#!/bin/bash\nexec 3<>\"/dev/tcp/${NFLTR_DB_1_PG%:*}/${NFLTR_DB_1_PG#*:}\" && echo from the report >&3 && head -n 1 <&3\n"
	if err := os.WriteFile(filepath.Join(ana.home, "nightly-report"), []byte(report), 0o700); err != nil { // #nosec G306 -- the test's own script
		t.Fatal(err)
	}
	if out := pass.run(ana, "ana-laptop"); !strings.Contains(out, "from the report") {
		t.Fatalf("the command did not reach the service:\n%s", out)
	}
	pass.done(5, 5*time.Minute)

	// The root: a new one, and ana's laptop follows it with nothing but its
	// own service renewing it; then a new second recovery key.
	first := recoveryKey(home)
	root := j.guide(page, "root", nil)
	root.own = []string{"/Volumes/USB-A/recovery.key", first, "/Volumes/USB-B/recovery.key.2", first + ".2"}
	root.run(home, "home", journeyPass, journeyPass)
	why := "not tried"
	for deadline := stalltest.NewDeadline(60 * time.Second); why != "" && !deadline.Passed(); time.Sleep(time.Second) { //realclock: real nfltr and relay processes
		why = j.pipe(ana, "db-1/pg", false)
	}
	if why != "" {
		t.Fatalf("ana's laptop, which serves nothing, does not reach db-1/pg after the rotation: %s", why)
	}
	root.run(home, "home", "y", journeyPass)
	root.done(6, 5*time.Minute)

	// The day after: ana's only laptop is lost, and she comes back under her
	// own address by a new invite, on that same laptop once it is found; then
	// it is lost again. Her access is her person's, so nobody allows it again.
	for range 2 {
		if out, err := j.run("invite", home, passphrases(1), true, "people", "invite", "ana@example.com"); err == nil || !strings.Contains(out, "is in the organisation already") || !strings.Contains(out, "nfltr machines revoke ") {
			t.Fatalf("an invite for ana, whose laptop is in: %v, want refused naming its revoke\n%s", err, out)
		}
		live := regexp.MustCompile(`(?m)^ana@example\.com +member +(\S+)$`).FindStringSubmatch(j.mustRun(t, home, "people", "list"))
		if live == nil {
			t.Fatal("people list shows no machine of ana's")
		}
		j.mustRun(t, home, "machines", "revoke", live[1])
		out, err := j.cmd(ana, "", false, "status").CombinedOutput()
		if err == nil || !strings.Contains(string(out), "nfltr people invite ana@example.com ") || strings.Contains(string(out), "machines add") {
			t.Fatalf("nfltr status on ana's revoked laptop: %v, want the new invite and no other way:\n%s", err, out)
		}
		invited, err := j.run("invite", home, passphrases(1), true, "people", "invite", "ana@example.com")
		invite := regexp.MustCompile(`(?m)^invite .*$`).FindString(invited)
		if err != nil || invite == "" {
			t.Fatalf("ana invited again: %v\n%s", err, invited)
		}
		if out, err := j.run("sign-in", ana, invite+"\n", true, "login", "--join", "-"); err != nil || !strings.Contains(out, "as ana@example.com") || strings.Contains(out, "("+live[1]+")") {
			t.Fatalf("ana's return after %s: %v\n%s", live[1], err, out)
		}
		if why := j.pipe(ana, "db-1/pg", false); why != "" {
			t.Fatalf("ana, back after %s, does not reach db-1/pg: %s", live[1], why)
		}
	}
	if out, err := j.run("passphrase", home, passphrases(1), true, "people", "remove", "ana@example.com"); err != nil {
		t.Fatalf("people remove: %v\n%s", err, out)
	}
	if out := j.pipeRefusal(ana, "db-1/pg"); out == "" {
		t.Error("ana reached db-1/pg after her removal")
	}

	revoke := j.guide(page, "revoke", nil)
	if out := revoke.run(home, "home"); !strings.Contains(out, "within 10 minutes if it withholds the push") {
		t.Fatalf("nfltr machines revoke does not give the guide's times:\n%s", out)
	}
	if code := p.exitCode(t, 60*time.Second); code == 0 {
		t.Errorf("the revoked machine's nfltr serve ended with exit 0:\n%s", p.output())
	}
	revoke.done(1, 5*time.Minute)
}

// mustRun is nfltr args on m, which must exit 0; its output.
func (j *journey) mustRun(t *testing.T, m *journeyMachine, args ...string) string {
	t.Helper()
	out, err := j.cmd(m, "", false, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("nfltr %s on %s: %v\n%s", strings.Join(args, " "), m.name, err, out)
	}
	return string(out)
}
