// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// orgOf is the organisation m is enrolled in, "" for none.
func orgOf(m *journeyMachine) string {
	om, err := orgmachine.Open(filepath.Join(filepath.Dir(m.config), "org", "machine"))
	if err != nil {
		return ""
	}
	return om.OrgID()
}

// codeFile writes text to a file in m's home (the code a person carries).
func codeFile(t *testing.T, m *journeyMachine, text string) string {
	t.Helper()
	f := filepath.Join(m.home, "join.code")
	if err := os.WriteFile(f, []byte(text+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// TestJourneyLoginJoin is nfltr login and nfltr join in either order:
// nine stories against one relay and one team organisation (the account
// of its issuer's machine, boss), each story a new machine. The replace
// asks the relay to check the organisation of one is empty (DELETE of
// the bind): against a relay without it, stories 1 and 8 are refused.
func TestJourneyLoginJoin(t *testing.T) {
	j := newJourney(t)
	boss := j.machine("boss", "")
	j.login(boss, true)
	team := orgOf(boss)
	if team == "" {
		t.Fatal("the issuer's login made no organisation")
	}
	inTeam := func(t *testing.T, m *journeyMachine, out string) {
		t.Helper()
		if got := orgOf(m); got != team {
			t.Fatalf("%s is in %q, not the team's %s\n%s", m.name, got, team, out)
		}
	}
	solo := func(t *testing.T, name string) (*journeyMachine, string) {
		t.Helper()
		m := j.machine(name, "") // an account of its own
		j.login(m, true)
		held := orgOf(m)
		if held == "" || held == team {
			t.Fatalf("%s's login made no organisation of one: %q", name, held)
		}
		return m, held
	}

	t.Run("1 login then join: replace confirmed", func(t *testing.T) {
		m, held := solo(t, "one")
		f := codeFile(t, m, j.machineCode(boss, m, "boss", true))
		out, err := j.answer("confirm", m, "y\n", "join", "--code-file", f)
		if err != nil || !strings.Contains(out, "Replaced your organisation of one") {
			t.Fatalf("join: %v\n%s", err, out)
		}
		inTeam(t, m, out)
		aside := filepath.Join(filepath.Dir(m.config), "replaced-"+held)
		for _, f := range []string{"org", "nfltr-recovery.key", "nfltr-recovery.key.2", "relay-machine.key"} {
			if _, err := os.Stat(filepath.Join(aside, f)); err != nil {
				t.Fatalf("the old organisation's %s is not kept: %v", f, err)
			}
		}
	})
	t.Run("2 login --join: no organisation of one", func(t *testing.T) {
		m := j.machine("two", "boss")
		f := codeFile(t, m, j.machineCode(boss, m, "boss", true))
		out, err := j.run("sign-in", m, "", true, "login", "--join", f)
		if err != nil || strings.Contains(out, "Making your organisation of one") {
			t.Fatalf("login --join: %v\n%s", err, out)
		}
		inTeam(t, m, out)
		if _, err := os.Stat(recoveryKey(m)); !os.IsNotExist(err) {
			t.Fatalf("login --join made a recovery key: %v", err)
		}
	})
	t.Run("3 login --no-org then join", func(t *testing.T) {
		m := j.machine("three", "")
		j.login(m, false)
		f := codeFile(t, m, j.machineCode(boss, m, "boss", true))
		out, err := j.run("machine", m, "", false, "join", "--code-file", f)
		if err != nil {
			t.Fatalf("join: %v\n%s", err, out)
		}
		inTeam(t, m, out)
	})
	t.Run("4 an organisation with a second machine: refused", func(t *testing.T) {
		m, held := solo(t, "four")
		j.addMachine(m, j.machine("four-b", "four"))
		f := codeFile(t, m, j.machineCode(boss, m, "boss", true))
		out, err := j.answer("confirm", m, "y\n", "join", "--code-file", f)
		if err == nil || !strings.Contains(out, "four-b") || !strings.Contains(out, "nothing was changed") || orgOf(m) != held {
			t.Fatalf("join over a two-machine organisation: %v, in %q\n%s", err, orgOf(m), out)
		}
	})
	t.Run("5 login on an account with an organisation, then join", func(t *testing.T) {
		m := j.machine("five", "boss")
		code := filepath.Join(m.home, "relay.code")
		if err := os.WriteFile(code, j.relayCode(m), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := j.run("sign-in", m, "", true, "login", "--relay", "127.0.0.1:"+strconv.Itoa(j.r.port), "--proxy-url", "https://"+j.r.httpAddr(), "--cert-sha256", j.r.pin, "--code-file", code)
		if err != nil || strings.Contains(out, "Making your organisation of one") || orgOf(m) != "" {
			t.Fatalf("login: %v\n%s", err, out)
		}
		f := codeFile(t, m, j.machineCode(boss, m, "boss", false))
		if out, err = j.run("machine", m, "", false, "join", "--code-file", f); err != nil {
			t.Fatalf("join: %v\n%s", err, out)
		}
		inTeam(t, m, out)
	})
	// This relay is one's own: its own code signs the machine in, never
	// nfltr.xyz's sign-in (config TestJoinWithoutARelayAccountOnYourOwnRelay
	// has both relays' texts).
	t.Run("6 join with no login: the relay's own code first", func(t *testing.T) {
		m := j.machine("six", "boss")
		f := codeFile(t, m, j.machineCode(boss, m, "boss", false))
		out, err := j.run("machine", m, "", false, "join", "--code-file", f)
		if err == nil || !strings.Contains(out, "nfltr relay machines code --data-dir <its data dir> --name six ") || !strings.Contains(out, "nothing was changed") || strings.Contains(out, "nfltr login") {
			t.Fatalf("join with no login: %v\n%s", err, out)
		}
	})
	t.Run("7 replace declined: nothing changes", func(t *testing.T) {
		m, held := solo(t, "seven")
		f := codeFile(t, m, j.machineCode(boss, m, "boss", true))
		out, err := j.answer("confirm", m, "n\n", "join", "--code-file", f)
		if !strings.Contains(out, "not replaced") {
			t.Fatalf("no question answered: %v\n%s", err, out)
		}
		if err == nil || !strings.Contains(out, "nothing was changed") || orgOf(m) != held {
			t.Fatalf("declined: %v, in %q\n%s", err, orgOf(m), out)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(m.config), "replaced-"+held)); !os.IsNotExist(err) {
			t.Fatalf("a declined replace moved something aside: %v", err)
		}
	})
	t.Run("8 interrupted mid-replace: one organisation, keys kept, rerun finishes", func(t *testing.T) {
		m, held := solo(t, "eight")
		orgHalf := j.machineCode(boss, m, "boss", false)
		// codeWith is the machine code with relay code rc (harness: the
		// hosted relay's machines add carries one).
		codeWith := func(rc []byte) string {
			mc, err := orgcli.ParseMachineCode([]byte(orgHalf))
			rm, rerr := orgcli.ParseMachineCode(rc)
			if err != nil || rerr != nil {
				t.Fatalf("codes: %v %v", err, rerr)
			}
			mc.Code, mc.Relay, mc.Proxy, mc.Pin = rm.Code, rm.Relay, rm.Proxy, rm.Pin
			return orgcli.FormatMachineCode(mc)
		}
		// A relay half the relay refuses (unknown): the replace stops
		// after the relay's release, at the relay enrolment.
		rc, err := orgcli.ParseMachineCode(j.relayCodeIn(m, "boss"))
		if err != nil {
			t.Fatal(err)
		}
		rc.Code = "enr_unknown" + rc.Code[len(rc.Code)/2:]
		rcText := []byte(orgcli.FormatMachineCode(rc))
		f := codeFile(t, m, codeWith(rcText))
		out, err := j.run("confirm", m, "", false, "join", "--replace-org", "--code-file", f)
		if err == nil || orgOf(m) != held {
			t.Fatalf("the stopped join: %v, in %q\n%s", err, orgOf(m), out)
		}
		aside := filepath.Join(filepath.Dir(m.config), "replaced-"+held)
		if _, err := os.Stat(filepath.Join(aside, "relay-machine.key")); err != nil {
			t.Fatalf("the relay credential is not kept: %v", err)
		}
		// The rerun, the same organisation code with a fresh relay half.
		f = codeFile(t, m, codeWith(j.relayCodeIn(m, "boss")))
		if out, err = j.run("confirm", m, "", false, "join", "--replace-org", "--code-file", f); err != nil {
			t.Fatalf("the rerun: %v\n%s", err, out)
		}
		inTeam(t, m, out)
		if orgOfDir(filepath.Join(aside, "org")) != held {
			t.Fatalf("the old organisation is not recoverable at %s", aside)
		}
	})
	t.Run("9 no terminal over an organisation of one: needs the flag", func(t *testing.T) {
		m, held := solo(t, "nine")
		f := codeFile(t, m, j.machineCode(boss, m, "boss", true))
		out, err := j.run("machine", m, "", false, "join", "--code-file", f)
		if err == nil || !strings.Contains(out, "--replace-org") || orgOf(m) != held {
			t.Fatalf("join with no terminal: %v, in %q\n%s", err, orgOf(m), out)
		}
	})
}

// answer runs a typed command on a terminal (pty) whose one question the
// person answers (kind: a journeyAllowed key). stdin stays open a while
// after the answer: macOS script(1) puts its end-of-file (^D) ahead of
// input still queued.
func (j *journey) answer(kind string, m *journeyMachine, ans string, args ...string) (string, error) {
	j.t.Helper()
	j.record(kind, m, "nfltr "+strings.Join(args, " "), "(answers "+strings.TrimSpace(ans)+")")
	c := j.cmd(m, "", true, args...)
	c.Stdin = &heldReader{hold: 5 * time.Second, r: strings.NewReader(ans)}
	out, err := c.CombinedOutput()
	if err != nil {
		j.t.Logf("  -> %v\n%s", err, tail(string(out), 15))
	}
	return string(out), err
}

// heldReader yields r, then holds its end-of-file back for a while.
type heldReader struct {
	hold time.Duration
	r    io.Reader
}

func (h *heldReader) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	if err == io.EOF {
		time.Sleep(h.hold)
	}
	return n, err
}

// orgOfDir is the organisation of the enrolment in org directory dir.
func orgOfDir(dir string) string {
	om, err := orgmachine.Open(filepath.Join(dir, "machine"))
	if err != nil {
		return ""
	}
	return om.OrgID()
}
