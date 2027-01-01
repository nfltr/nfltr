// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var passLine = regexp.MustCompile(`nfltr access take (nfltr-pass1\.\S+)`)

// passJourney is an organisation whose machine db-1 serves db-1/pg, which a
// rule lets ana-mac use and pass on once; ben-laptop has no rule. The
// organisation is made by the nfltr released, when it names one, and the
// machines old names go on running it: owner-mac its issuer, whose commands
// from then on, the root's, are this tree's.
type passJourney struct {
	*journey
	owner, db, ana, ben *journeyMachine
}

const passTarget = "db-1/pg"

func newPassJourney(t *testing.T, released string, old ...string) *passJourney {
	t.Helper()
	jj := newJourney(t)
	j := &passJourney{jj, jj.machine("owner-mac", "admin"), jj.machine("db-1", "admin"), jj.machine("ana-mac", "admin"), jj.machine("ben-laptop", "admin")}
	if slices.Contains(old, j.db.name) {
		j.db.bin = released
	}
	if released == "" {
		j.login(j.owner, true)
	} else { // it makes the organisation: one of this tree's no older member reads
		j.owner.bin = released
		j.loggedIn(j.owner, true)
		j.waitIssuer(j.owner)
		if !slices.Contains(old, j.owner.name) { // updated: its service runs this tree's
			j.owner.bin = ""
			j.says(j.owner, "daemon", "install")
			j.waitIssuer(j.owner)
		}
	}
	for _, m := range []*journeyMachine{j.db, j.ana, j.ben} {
		j.addMachine(j.owner, m)
	}
	j.owner.bin = ""
	j.serve(j.db, "pg", "harness", "(the test database)", "--e2ee")
	j.signed("access", "remove", "--yes", "all", "all/*")
	j.signed("access", "allow", "ana-mac", passTarget, "--pass-on", "1")
	if why := j.pipe(j.ana, passTarget, false); why != "" {
		t.Fatalf("ana, by the rule: %s", why)
	}
	return j
}

// signed runs a command of the root's machine that asks its passphrase.
func (j *passJourney) signed(args ...string) {
	j.t.Helper()
	if out, err := j.cmd(j.owner, passphrases(1), true, args...).CombinedOutput(); err != nil {
		j.t.Fatalf("nfltr %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// says is what nfltr args prints on m, whatever its exit.
func (j *passJourney) says(m *journeyMachine, args ...string) string {
	out, err := j.cmd(m, "", false, args...).CombinedOutput()
	j.t.Logf("[%s] nfltr %s: %v\n%s", m.name, strings.Join(args, " "), err, out)
	return string(out)
}

// give has ana pass db-1/pg on to ben, who takes it: the pass's id.
func (j *passJourney) give(args ...string) string {
	j.t.Helper()
	out := j.says(j.ana, append([]string{"access", "pass", passTarget, "ben-laptop"}, args...)...)
	line, id := passLine.FindStringSubmatch(out), regexp.MustCompile(`revoke (p-[0-9a-f]+)`).FindStringSubmatch(out)
	if line == nil || id == nil {
		j.t.Fatal("no line to send")
	}
	if out := j.says(j.ben, "access", "take", line[1]); !strings.Contains(out, "ana-mac lets you use "+passTarget) {
		j.t.Fatal("ben did not take it")
	}
	return id[1]
}

// TestJourneyPassOn is access handed on from one person to the next and to a
// command, by the real nfltr and relay on machines of their own: a
// colleague's sessions open on it, a revoke ends one that runs on a direct
// path, a command reaches the service with no key of its own, the giver's
// own end ends what they gave, and the audit names both.
func TestJourneyPassOn(t *testing.T) {
	t.Parallel()
	j := newPassJourney(t, "")
	j.pipeRefusal(j.ben, passTarget)

	// A revoke in the middle of a direct session.
	id := j.give()
	ended := j.holdPipe(j.ben, passTarget, "--direct=on")
	time.Sleep(3 * time.Second) //realclock: real processes; the session moves to a direct path meanwhile
	start := time.Now()
	j.says(j.ana, "access", "revoke", id)
	words := ended()
	t.Logf("ben's session ended %s after the revoke:\n%s", time.Since(start).Round(100*time.Millisecond), words)
	if !strings.Contains(words, `"path":"direct"`) {
		t.Errorf("the session never went direct:\n%s", words)
	}
	for when, said := range map[string]string{"the session's end": words, "the next open": j.pipeRefusal(j.ben, passTarget)} {
		if !strings.Contains(said, "ana-mac's pass for "+passTarget+" was ended before its time. Ask ana-mac for another.") {
			t.Errorf("%s does not say who ended it and what to do:\n%s", when, said)
		}
	}

	// A command, which gets a port and no key.
	const useIt = `exec 3<>"/dev/tcp/${NFLTR_DB_1_PG%:*}/${NFLTR_DB_1_PG#*:}" && echo from the command >&3 && head -n 1 <&3; `
	if out := j.says(j.ana, "access", "pass", passTarget, "--for", "10m", "--name", "report", "--", "bash", "-c", useIt+"exit 3"); !strings.Contains(out, "report may use db-1/pg at $NFLTR_DB_1_PG until ") || !strings.Contains(out, "\nfrom the command\n") {
		t.Errorf("the command did not reach the service:\n%s", out)
	}
	if out := j.says(j.ana, "access"); !strings.Contains(out, "the command report may use db-1/pg no more: it was ended") {
		t.Errorf("the run's pass stands after the command:\n%s", out)
	}

	// nfltr killed: the command's port, and the only key, are gone with it.
	port := filepath.Join(j.ana.home, "port")
	c := j.cmd(j.ana, "", false, "access", "pass", passTarget, "--name", "orphan", "--", "bash", "-c", useIt+`echo "$NFLTR_DB_1_PG" >"$0"; exec sleep 5`, port)
	c.WaitDelay = time.Second
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	addr := ""
	for range 60 {
		if addr = strings.TrimSpace(string(readFile(port))); addr != "" {
			break
		}
		time.Sleep(500 * time.Millisecond) //realclock: a real command's start
	}
	_ = c.Process.Kill()
	_ = c.Wait()
	if addr == "" {
		t.Fatal("the command did not start")
	}
	if con, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		_ = con.Close()
		t.Errorf("%s still answers after nfltr was killed", addr)
	}

	// An admin ends what somebody else gave, by its whole name.
	another := j.give()
	ended = j.holdPipe(j.ben, passTarget)
	time.Sleep(3 * time.Second) //realclock: as above
	start = time.Now()
	if out := j.says(j.owner, "access", "revoke", another); !strings.Contains(out, another+" is ended: the issuer lists it") {
		t.Errorf("the admin's revoke: %s", out)
	}
	words = ended()
	t.Logf("ben's session ended %s after the admin's revoke:\n%s", time.Since(start).Round(100*time.Millisecond), words)
	j.pipeRefusal(j.ben, passTarget)

	// The giver loses the access themselves: so does whoever they gave it to.
	j.give("--until", time.Now().Add(26*time.Hour).Format(time.RFC3339))
	ended = j.holdPipe(j.ben, passTarget)
	time.Sleep(3 * time.Second) //realclock: as above: a cut as the path changes carries no reason
	start = time.Now()
	j.signed("access", "remove", "ana-mac", passTarget)
	words = ended()
	t.Logf("ben's session ended %s after ana's rule:\n%s", time.Since(start).Round(100*time.Millisecond), words)
	for when, said := range map[string]string{"the session's end": words, "the next open": j.pipeRefusal(j.ben, passTarget)} {
		if !strings.Contains(said, "You use db-1/pg on a pass from ana-mac: they may have ended it, or lost the access themselves. Ask ana-mac.") {
			t.Errorf("%s: %s", when, said)
		}
	}

	// The audit names every step's giver and holder.
	var log string
	want := regexp.MustCompile(`pass ` + id + ` by \S*ana-mac for \S*ben-laptop(?s:.*)pass p-[0-9a-f]+ by \S*ana-mac for "report"`)
	for range 20 {
		if log = j.says(j.owner, "access", "log"); want.MatchString(log) {
			return
		}
		time.Sleep(3 * time.Second) //realclock: a machine ships its audit every 30 s
	}
	t.Errorf("the audit does not name the passes:\n%s", log)
}

// TestJourneyPassOnReleased is the same between this nfltr and the released
// one that NFLTR_RELEASED_BIN names (v2.1.144): a serving machine that is
// not updated reads a rule with --pass-on as the rule it was, and lets nobody
// in on a pass, who reads what to update; an issuer that is not updated
// carries the rule and lists no pass's end, which its giver reads.
func TestJourneyPassOnReleased(t *testing.T) {
	t.Parallel()
	old := os.Getenv("NFLTR_RELEASED_BIN")
	if old == "" {
		t.Skip("NFLTR_RELEASED_BIN names no released nfltr")
	}
	t.Run("the serving machine", func(t *testing.T) {
		t.Parallel()
		j := newPassJourney(t, old, "db-1") // ana was let in there, by the rule with --pass-on
		j.give()
		if said := j.pipeRefusal(j.ben, passTarget); !strings.Contains(said, "db-1 does not take access that a colleague passed on: it does not serve pg, or its nfltr is from before v2.1.147. Its owner updates it with: nfltr update") {
			t.Errorf("ben does not read what to do:\n%s", said)
		}
		if why := j.pipe(j.ana, passTarget, false); why != "" {
			t.Errorf("ana, by the rule, after that: %s", why)
		}
	})
	t.Run("the issuer", func(t *testing.T) {
		t.Parallel()
		j := newPassJourney(t, old, "owner-mac")
		id := j.give()
		ended := j.holdPipe(j.ben, passTarget)
		if said := j.says(j.ana, "access", "revoke", id); !strings.Contains(said, "The issuer's nfltr is from before v2.1.147 and does not list ended passes") {
			t.Errorf("ana does not read that the issuer lists nothing:\n%s", said)
		}
		if words := ended(); !strings.Contains(words, "Ask ana-mac") {
			t.Errorf("ben's session did not end at the revoke:\n%s", words)
		}
	})
}
