// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/appenrol/idptest"
)

// team is a journey of a small team: its owner's machine home, which made
// the organisation, and an identity provider the people sign in at.
type team struct {
	*journey
	t    *testing.T
	idp  *idptest.IdP
	home *journeyMachine
}

func newTeam(t *testing.T) *team {
	t.Helper()
	idp := idptest.New("ana@example.com")
	t.Cleanup(idp.Close)
	r := newRelay(t, []string{"SECURITY_SIGN_IN_ISSUER=" + idp.URL, "SECURITY_SIGN_IN_CLIENT_ID=nfltr"})
	r.firstFree = true
	r.start(t)
	j := journeyOn(t, r)
	tm := &team{journey: j, t: t, idp: idp, home: j.machine("home", "")}
	j.joinFirst(tm.home)
	tm.root(tm.home, "org", "issuer", "renew", "--groups", "all,dev")
	tm.ok(tm.home, "org", "sso", "add", "--id", "dev", "--issuer", idp.URL, "--client-id", "nfltr", "--groups", "dev")
	return tm
}

// do runs nfltr args on m and returns what it said.
func (tm *team) do(m *journeyMachine, args ...string) (string, error) {
	tm.t.Helper()
	tm.record("team", m, "nfltr "+strings.Join(args, " "), "")
	out, err := tm.cmd(m, "", false, args...).CombinedOutput()
	return string(out), err
}

func (tm *team) ok(m *journeyMachine, args ...string) string {
	tm.t.Helper()
	out, err := tm.do(m, args...)
	if err != nil {
		tm.t.Fatalf("%s$ nfltr %s: %v\n%s", m.name, strings.Join(args, " "), err, out)
	}
	return out
}

// refused runs args, which must fail and say every one of want.
func (tm *team) refused(m *journeyMachine, args []string, want ...string) {
	tm.t.Helper()
	out, err := tm.do(m, args...)
	if err == nil {
		tm.t.Fatalf("%s$ nfltr %s went through, want it refused\n%s", m.name, strings.Join(args, " "), out)
	}
	tm.says(out, want...)
}

func (tm *team) says(out string, want ...string) {
	tm.t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			tm.t.Fatalf("it does not say %q:\n%s", w, out)
		}
	}
}

// root runs a command that asks for the root's passphrase.
func (tm *team) root(m *journeyMachine, args ...string) string {
	tm.t.Helper()
	out, err := tm.runTyped("passphrase", m, journeyPass+"\n", args...)
	if err != nil {
		tm.t.Fatalf("%s$ nfltr %s: %v\n%s", m.name, strings.Join(args, " "), err, out)
	}
	return out
}

// invite has the root's machine from invite email, who joins with m.
func (tm *team) invite(from, m *journeyMachine, email string, more ...string) string {
	tm.t.Helper()
	said := tm.root(from, append([]string{"people", "invite", email, "--sign-in", "dev"}, more...)...)
	tm.joins(from, m, email, said)
	return said
}

// joins has email join with m by the invite that people invite on from said.
func (tm *team) joins(from, m *journeyMachine, email, said string) {
	tm.t.Helper()
	inv := regexp.MustCompile(`(?m)^invite .*$`).FindString(strings.ReplaceAll(said, "\r", ""))
	if inv == "" {
		tm.t.Fatalf("no invite in:\n%s", said)
	}
	tm.idp.Email = email
	args := []string{"login", "--join", "-", "--machine", m.name}
	if strings.Contains(said, "nfltr-relay machines code") { // the invite's machine makes no relay code
		args = append(args, "--code-file", writeFile(tm.t, m.home, "relay.code", string(tm.relayCodeIn(m, from.name))))
	}
	if out, err := tm.runTyped("paste", m, inv+"\n", args...); err != nil {
		tm.t.Fatalf("%s joins on %s: %v\n%s", email, m.name, err, out)
	}
}

// add has from add its person's machine m and returns what m's join said.
func (tm *team) add(from, m *journeyMachine) (string, error) {
	tm.t.Helper()
	return tm.join(m, tm.ok(from, "machines", "add", m.name, "--group", "dev"))
}

func (tm *team) join(m *journeyMachine, code string) (string, error) {
	tm.t.Helper()
	return tm.runTyped("paste", m, tm.carriedCode(code, m, "home", true)+"\n", "join")
}

// An owner lets each member have two machines (nfltr people limit): the
// member's third is refused before a code is made, and a code made before
// the limit is refused by the issuer at the join; ending one makes room
// (relay spec/rootheld/MachineLimit.tla NeverAddedPast, RefusedCodeStays).
func TestJourneyTeamLimit(t *testing.T) {
	t.Parallel()
	if os.Getenv("NFLTR_JOURNEY") != "1" {
		t.Skip("a small team's journey runs with NFLTR_JOURNEY=1 (make test-journey)")
	}
	tm := newTeam(t)
	laptop, box := tm.machine("ana-laptop", "home"), tm.machine("ana-box", "home")
	tm.invite(tm.home, laptop, "ana@example.com")
	early := tm.machine("ana-old", "home")
	code := tm.ok(laptop, "machines", "add", early.name, "--group", "dev")
	tm.says(tm.root(tm.home, "people", "limit", "2"), "a member may have up to 2 machines")
	if out, err := tm.add(laptop, box); err != nil {
		t.Fatalf("ana's second machine: %v\n%s", err, out)
	}
	tm.refused(laptop, []string{"machines", "add", "ana-third", "--group", "dev"},
		"a member may have up to 2 machines", "nfltr machines revoke", "nfltr people limit 3", "nothing was made")
	if out, err := tm.join(early, code); err == nil {
		t.Fatalf("a third machine joined by a code from before the limit\n%s", out)
	} else {
		tm.says(out, "a member may have 2", "nfltr machines revoke NAME")
	}
	tm.ok(laptop, "machines", "revoke", box.name)
	again := tm.machine("ana-new", "home")
	if out, err := tm.add(laptop, again); err != nil {
		t.Fatalf("ana's machine after one was ended: %v\n%s", err, out)
	}
}

// A small team, on real binaries: its owner has one laptop, bea is a second
// admin, ana and cy are members with two machines each. A group's rule says
// who reaches bea's service. ana leaves by themselves, stopped half way once;
// bea removes cy. The owner prepares for the loss of their laptop, loses it,
// and comes back on a new one through bea.
func TestJourneyTeam(t *testing.T) {
	t.Parallel()
	if os.Getenv("NFLTR_JOURNEY") != "1" {
		t.Skip("a small team's journey runs with NFLTR_JOURNEY=1 (make test-journey)")
	}
	tm := newTeam(t)
	home := tm.home
	bea := tm.machine("bea-laptop", "home")
	ana, anaBox := tm.machine("ana-laptop", "home"), tm.machine("ana-box", "home")
	cy, cyBox := tm.machine("cy-laptop", "home"), tm.machine("cy-box", "home")

	g := tm.guide("organisations.md", "small-team", map[string]string{
		"<receive key>": `(nfltr-move1:\S+)`,
	})
	const pass = journeyPass

	// The people, their machines and what they reach.
	const alone = "If you lose it, everybody loses the organisation"
	if out := tm.ok(home, "org", "status"); strings.Contains(out, alone) {
		t.Fatalf("an organisation of one is told of a team:\n%s", out)
	}
	said := g.run(home, "owner", pass)
	tm.says(said, "nfltr people set bea@example.com admin", alone, "run nfltr org move receive (it prints")
	tm.joins(home, bea, "bea@example.com", said)
	g.run(home, "owner", pass)
	tm.joins(home, ana, "ana@example.com", g.run(home, "owner", pass))
	tm.invite(home, cy, "cy@example.com")
	tm.serve(bea, "pg", journeyGoal, "")
	g.run(home, "owner", pass)
	g.run(home, "owner", pass)
	tm.says(g.run(home, "owner", pass), "a member may have up to 3 machines")
	if out, err := tm.join(anaBox, g.run(ana, "member")); err != nil {
		t.Fatalf("ana-box joins: %v\n%s", err, out)
	}
	if out, err := tm.add(cy, cyBox); err != nil {
		t.Fatalf("cy-box joins: %v\n%s", err, out)
	}
	reach := func(m *journeyMachine, want bool) {
		t.Helper()
		if why := tm.pipe(m, "bea-laptop/pg", true); (why == "") != want {
			t.Fatalf("%s reaches bea-laptop/pg: want %v, got %q", m.name, want, why)
		}
	}
	for _, m := range []*journeyMachine{ana, anaBox, cy, cyBox} {
		reach(m, true)
	}
	tm.says(g.run(ana, "member"), "ana-laptop may use:", "bea-laptop/pg")
	tm.says(g.run(ana, "member"), "bea@example.com", "admin", "ana-box, ana-laptop", "cy-box, cy-laptop")
	tm.refused(ana, []string{"people", "invite", "x@example.com"}, "only its owner's machine", "nfltr people list")
	tm.refused(bea, []string{"people", "leave", "--yes"}, "nfltr people set bea@example.com member")
	tm.says(tm.ok(home, "org", "status"), alone)

	// Before the loss: the issuer moves to bea's machine, which stays on.
	key := regexp.MustCompile(`nfltr-move1:\S+`)
	recv := g.start(bea, "admin", key.String())
	g.run(home, "owner", pass)
	if code := recv.exitCode(t, time.Minute); code != 0 {
		t.Fatalf("org move receive: exit %d\n%s", code, recv.output())
	}
	g.run(bea, "admin")
	tm.waitIssuer(bea)
	if out := tm.ok(home, "people", "list"); strings.Contains(out, alone) || !strings.Contains(out, "cy-laptop") {
		t.Fatalf("the owner's list after the move:\n%s", out)
	}

	// The laptop is gone, with the root on it.
	recovery := recoveryKey(home)
	g.own = []string{"nfltr-recovery.key", recovery, "old-laptop", home.name}
	tm.stopDaemon(home)
	if err := os.Rename(filepath.Dir(home.config), filepath.Join(home.home, "lost")); err != nil {
		t.Fatal(err)
	}
	g.run(bea, "admin", pass, pass)
	g.run(bea, "admin")
	lead := tm.machine("lead-new", "home")
	tm.joins(bea, lead, "you@example.com", g.run(bea, "admin", pass))
	g.run(bea, "admin", pass)
	reach(lead, true)
	tm.waitSays(lead, "you@example.com                admin   lead-new", "people", "list")

	// ana leaves; the first run stops before the last removal.
	stopped := tm.cmd(ana, "", false, "people", "leave", "--yes")
	stopped.Env = append(stopped.Env, teststep.Env+"=people-leave/self")
	p := startProc(t, "leave", stopped)
	p.waitFor(t, time.Minute, func(out string) bool { return strings.Contains(out, "people-leave/self pid") })
	p.kill()
	tm.says(p.output(), "ana-box is out")
	reach(ana, true) // while ana is in, this machine can finish it
	tm.says(g.run(ana, "member", "y"), "ana-laptop is out", "You left organisation", "nfltr people invite ana@example.com")
	reach(anaBox, false)
	tm.waitSays(bea, "ana@example.com                left on ", "people", "list")
	tm.says(tm.ok(ana, "logout"), "nothing to log out")

	// The owner, an admin again, removes cy from the new laptop.
	tm.says(g.run(lead, "owner"), "removed cy@example.com", "cy-box", "cy-laptop")
	reach(cy, false)
	reach(cyBox, false)
	reach(lead, true)
	g.done(57, 5*time.Minute)
}

// waitSays waits until args on m say want (the issuer's next status).
func (tm *team) waitSays(m *journeyMachine, want string, args ...string) {
	tm.t.Helper()
	var out string
	for d := stalltest.NewDeadline(time.Minute); ; time.Sleep(time.Second) { //realclock: real nfltr and relay processes
		if out, _ = tm.do(m, args...); strings.Contains(out, want) {
			return
		}
		if d.Passed() {
			tm.t.Fatalf("%s$ nfltr %s does not say %q:\n%s", m.name, strings.Join(args, " "), want, out)
		}
	}
}
