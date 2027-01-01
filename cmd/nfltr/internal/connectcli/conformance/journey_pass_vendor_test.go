// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// vendorPassJourney is a customer whose machine site-1 serves vendorTarget,
// which a rule lets ana-mac use and pass on, twice in a row and to people of
// other organisations, and a vendor in an account of its own with the
// engineer's machine eng-1 and a colleague's, fay-1. The machines old names
// run the nfltr released.
type vendorPassJourney struct {
	*passJourney // owner the customer's, db site-1, ana ana-mac
	hq, eng, fay *journeyMachine
	cid          string // the customer's organisation
}

func newVendorPassJourney(t *testing.T, released string, old ...string) *vendorPassJourney {
	t.Helper()
	jj := newJourney(t)
	j := &vendorPassJourney{passJourney: &passJourney{journey: jj, owner: jj.machine("customer", "admin"), db: jj.machine("site-1", "admin"), ana: jj.machine("ana-mac", "admin")},
		hq: jj.machine("vendor-hq", ""), eng: jj.machine("eng-1", "vendor-hq"), fay: jj.machine("fay-1", "vendor-hq")}
	if slices.Contains(old, "site-1") {
		j.db.bin = released
	}
	if released != "" { // it makes the organisation: one of this tree's no older member reads
		j.owner.bin = released
		j.loggedIn(j.owner, true)
		j.waitIssuer(j.owner)
		if !slices.Contains(old, "customer") {
			j.owner.bin = ""
			j.says(j.owner, "daemon", "install")
			j.waitIssuer(j.owner)
		}
	} else {
		j.login(j.owner, true)
	}
	for _, m := range []*journeyMachine{j.db, j.ana} {
		j.addMachine(j.owner, m)
	}
	j.owner.bin = "" // its commands are this tree's
	j.login(j.hq, true)
	for _, m := range []*journeyMachine{j.eng, j.fay} {
		j.addMachine(j.hq, m)
	}
	j.serve(j.db, "console", "harness", "(the customer's service)", "--e2ee")
	j.signed("access", "allow", "ana-mac", vendorTarget, "--pass-on", "2", "--outside")
	if j.cid = regexp.MustCompile(`o-[a-z0-9]{26}`).FindString(j.says(j.owner, "org", "status")); j.cid == "" {
		t.Fatal("no organisation id")
	}
	return j
}

var (
	passKeyLine = regexp.MustCompile(`nfltr-key1\.\S+`)
	passKeyCode = regexp.MustCompile(`(?m)^  ([A-Z2-7]{4}(?:-[A-Z2-7]{4}){3})$`)
	passNamed   = regexp.MustCompile(`revoke (p-[0-9a-f]+)`)
)

// key is what m sends whoever lets it in, and the code it reads out.
func (j *vendorPassJourney) key(m *journeyMachine) (line, code string) {
	j.t.Helper()
	out := j.says(m, "access", "key")
	c := passKeyCode.FindStringSubmatch(out)
	if line = passKeyLine.FindString(out); line == "" || c == nil {
		j.t.Fatal("no key to send")
	}
	return line, c[1]
}

// takes has to take the line that out, a pass's, prints: the pass's id.
func (j *vendorPassJourney) takes(to *journeyMachine, out string) string {
	j.t.Helper()
	line, id := passLine.FindStringSubmatch(out), passNamed.FindStringSubmatch(out)
	if line == nil || id == nil {
		j.t.Fatal("no line to send")
	}
	if out := j.says(to, "access", "take", line[1]); !strings.Contains(out, "lets you use "+vendorTarget) {
		j.t.Fatalf("%s did not take it", to.name)
	}
	return id[1]
}

// out has ana pass vendorTarget on to eng: the pass's id.
func (j *vendorPassJourney) out(args ...string) string {
	j.t.Helper()
	line, code := j.key(j.eng)
	return j.takes(j.eng, j.says(j.ana, append([]string{"access", "pass", vendorTarget, line, "--code", code}, args...)...))
}

// on has eng pass it on to fay.
func (j *vendorPassJourney) on() string {
	j.t.Helper()
	return j.takes(j.fay, j.says(j.eng, "access", "pass", "--org", j.cid, vendorTarget, "fay-1"))
}

func (j *vendorPassJourney) reaches(m *journeyMachine) {
	j.t.Helper()
	if why := j.pipe(m, vendorTarget, false, "--org", j.cid); why != "" {
		j.t.Fatalf("%s is not let in: %s", m.name, why)
	}
}

// ends holds a session of each of ms, runs end, and returns what each read
// when its session ended.
func (j *vendorPassJourney) ends(end func(), ms ...*journeyMachine) []string {
	j.t.Helper()
	var held []func() string
	for _, m := range ms {
		held = append(held, j.holdPipe(m, vendorTarget, "--org", j.cid))
	}
	start := time.Now()
	end()
	var words []string
	for i, h := range held {
		words = append(words, h())
		j.t.Logf("%s's session ended %s after it:\n%s", ms[i].name, time.Since(start).Round(100*time.Millisecond), words[i])
	}
	return words
}

// TestJourneyPassToVendor is the vendor's story of
// Passed-on access, by the real nfltr and relay: a customer's
// person passes access to a vendor's engineer, who passes it to a colleague.
// Each end of it cuts the sessions that run, and says whom to ask.
func TestJourneyPassToVendor(t *testing.T) {
	t.Parallel()
	j := newVendorPassJourney(t, "")
	j.pipeRefusal(j.eng, vendorTarget, "--org", j.cid)
	id := j.out("--for", "4h", "--more", "1")
	j.reaches(j.eng)
	j.pipeRefusal(j.fay, vendorTarget, "--org", j.cid)
	on := j.on()
	j.reaches(j.fay)

	ended := func(said, by string) bool {
		return regexp.MustCompile(`"(` + by + `)'s pass for ` + vendorTarget + ` was ended before its time\. Ask (` + by + `) for another\.`).MatchString(strings.ReplaceAll(said, `\"`, `'`))
	}
	// The engineer ends the colleague's; their own goes on.
	words := j.ends(func() { j.says(j.eng, "access", "revoke", on) }, j.fay)
	if said := j.pipeRefusal(j.fay, vendorTarget, "--org", j.cid); !strings.Contains(words[0], "on a pass from eng-1: they may have ended it") || !ended(said, "eng-1") {
		t.Errorf("the colleague does not read who ended it:\n%s\n%s", words[0], said)
	}
	j.reaches(j.eng)
	j.on()
	j.reaches(j.fay)

	// The customer's person ends the engineer's in the middle of a session:
	// the colleague's goes with it.
	j.ends(func() { j.says(j.ana, "access", "revoke", id) }, j.eng, j.fay)
	if said := j.pipeRefusal(j.eng, vendorTarget, "--org", j.cid); !ended(said, `'owner@\S+' of organisation `+j.cid) {
		t.Errorf("the engineer does not read who ended it:\n%s", said)
	}
	j.pipeRefusal(j.fay, vendorTarget, "--org", j.cid)

	// The vendor removes the engineer: so ends what they passed on.
	j.out("--more", "1")
	j.on()
	j.reaches(j.fay)
	j.ends(func() {
		if out, err := j.cmd(j.hq, passphrases(1), true, "machines", "revoke", "eng-1").CombinedOutput(); err != nil {
			t.Errorf("the vendor's removal: %v\n%s", err, out)
		}
	}, j.fay)
	j.pipeRefusal(j.fay, vendorTarget, "--org", j.cid)

	// The audit names every giver and holder, the vendor's beside its id.
	var log string
	want := regexp.MustCompile(`pass ` + id + ` by \S*ana-mac for \S*eng-1 of o-[a-z0-9]{26}, pass ` + on + ` by \S*eng-1 of o-[a-z0-9]{26} for \S*fay-1 of o-[a-z0-9]{26}`)
	for range 20 {
		if log = j.says(j.owner, "access", "log"); want.MatchString(log) {
			return
		}
		time.Sleep(3 * time.Second) //realclock: a machine ships its audit every 30 s
	}
	t.Errorf("the audit does not name the passes:\n%s", log)
}

// TestJourneyPassToVendorReleased is the same between this nfltr and the
// released one that NFLTR_RELEASED_BIN names: a serving machine that is not
// updated lets nobody of another organisation in on a pass, and an issuer
// that is not updated lists none; whoever meets it reads what to update.
func TestJourneyPassToVendorReleased(t *testing.T) {
	t.Parallel()
	old := os.Getenv("NFLTR_RELEASED_BIN")
	if old == "" {
		t.Skip("NFLTR_RELEASED_BIN names no released nfltr")
	}
	t.Run("the serving machine", func(t *testing.T) {
		t.Parallel()
		j := newVendorPassJourney(t, old, "site-1")
		j.out()
		if said := j.pipeRefusal(j.eng, vendorTarget, "--org", j.cid); !strings.Contains(said, "site-1 does not take access passed on to another organisation: it does not serve console, or its nfltr is from before v2.1.148.") {
			t.Errorf("the engineer does not read what to do:\n%s", said)
		}
		if why := j.pipe(j.ana, vendorTarget, false); why != "" {
			t.Errorf("ana, by the rule, after that: %s", why)
		}
	})
	t.Run("the issuer", func(t *testing.T) {
		t.Parallel()
		j := newVendorPassJourney(t, old, "customer")
		line, code := j.key(j.eng)
		if said := j.says(j.ana, "access", "pass", vendorTarget, line, "--code", code); !strings.Contains(said, "your organisation's issuer runs an nfltr from before v2.1.148") || strings.Contains(said, "nfltr access take") {
			t.Errorf("ana does not read that the issuer lists no such pass:\n%s", said)
		}
	})
}

// TestJourneyPassToVendorWaysIn is the engineer's own day on such a pass:
// a port on their machine, a shell with their own key, and a file sent, each
// with --org and none without it.
func TestJourneyPassToVendorWaysIn(t *testing.T) {
	t.Parallel()
	j := newVendorPassJourney(t, "")
	j.fakeSSH()
	shell, inbox := j.machine("site-2", "admin"), j.machine("site-3", "admin")
	for _, m := range []*journeyMachine{shell, inbox} {
		j.addMachine(j.owner, m)
	}
	if out, err := j.shell(j.eng, "ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519", false).CombinedOutput(); err != nil {
		t.Fatalf("a key pair: %v\n%s", err, out)
	}
	if err := os.MkdirAll(filepath.Join(shell.home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(shell.home, ".ssh"), "authorized_keys", string(readFile(filepath.Join(j.eng.home, ".ssh", "id_ed25519.pub"))))
	in := filepath.Join(inbox.home, "in")
	if err := os.MkdirAll(in, 0o700); err != nil {
		t.Fatal(err)
	}
	startProc(t, "serve site-2/ssh", j.cmd(shell, "", false, "serve", "ssh", "--ssh"))
	startProc(t, "serve site-3/files", j.cmd(inbox, "", false, "serve", "files", "--recv", in, "--e2ee"))
	for _, target := range []string{"site-2/ssh", "site-3/files"} {
		j.signed("access", "allow", "ana-mac", target, "--pass-on", "1", "--outside")
	}
	line, code := j.key(j.eng)
	for _, target := range []string{vendorTarget, "site-2/ssh", "site-3/files"} {
		pass := passLine.FindStringSubmatch(j.says(j.ana, "access", "pass", target, line, "--code", code))
		if pass == nil {
			t.Fatalf("no line for %s", target)
		}
		if out := j.says(j.eng, "access", "take", pass[1]); !strings.Contains(out, "lets you use "+target) {
			t.Fatalf("not taken: %s", out)
		}
	}
	// until runs a command of the engineer's until ok, while the machine that
	// serves takes the rule.
	until := func(ok func(string) bool, args ...string) {
		t.Helper()
		out := ""
		for range 40 {
			b, err := j.cmd(j.eng, "", false, args...).CombinedOutput()
			if out = string(b); err == nil && ok(out) {
				return
			}
			time.Sleep(time.Second) //realclock: real nfltr and relay processes
		}
		t.Errorf("nfltr %s does not work:\n%s", strings.Join(args, " "), tail(out, 15))
	}
	until(func(out string) bool { return strings.Contains(out, "hello from a shell") }, "ssh", "--org", j.cid, "site-2/ssh", "--", "echo hello from a shell")
	file := writeFile(t, j.eng.home, "report.txt", "from the vendor")
	until(func(string) bool { return string(readFile(filepath.Join(in, "report.txt"))) == "from the vendor" }, "cp", "--org", j.cid, file, "site-3/files")

	j.reaches(j.eng) // site-1 has the rule
	p := startProc(t, "forward", j.cmd(j.eng, "", false, "forward", "--org", j.cid, vendorTarget, "--listen", "127.0.0.1:0"))
	at := regexp.MustCompile(`127\.0\.0\.1:\d+`)
	p.waitFor(t, 30*time.Second, at.MatchString)
	c, err := net.DialTimeout("tcp", at.FindString(p.output()), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second)) //realclock: real processes
	if _, err := io.WriteString(c, "by the port"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("by the port"))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "by the port" {
		t.Errorf("the port brings back %q: %v\n%s", got, err, tail(p.output(), 10))
	}
	for _, args := range [][]string{{"ssh", "site-2/ssh", "--", "true"}, {"cp", file, "site-3/files", "--open-timeout", "5s"}} {
		if out, err := j.cmd(j.eng, "", false, args...).CombinedOutput(); err == nil {
			t.Errorf("nfltr %s, without the organisation's id, worked:\n%s", strings.Join(args, " "), out)
		}
	}
}
