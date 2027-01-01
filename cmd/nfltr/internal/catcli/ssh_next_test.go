// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/adapters/inbound/sshd"
	"github.com/nfltr/nfltr/relay/client/orgid"
)

// TestSSHDeniedHint: ssh's "Permission denied (publickey)" gets the next
// step: the command that signs the rule naming this machine for the
// machine's service, then the key's way; no other end of ssh gets it.
func TestSSHDeniedHint(t *testing.T) {
	t.Parallel()
	said := `{"event":"open","target":"build-box/ssh"}` + "\nbuild-box.ssh: Permission denied (publickey).\n"
	got := sshDeniedHint(said, "laptop", "build-box", "ssh")
	for _, want := range []string{"build-box gives laptop no shell", "\n  nfltr access allow laptop build-box/ssh\n", "all all/*", "run this again", "cat ~/.ssh/id_ed25519.pub", "authorized_keys"} {
		if !strings.Contains(got, want) {
			t.Errorf("the hint names no %q:\n%s", want, got)
		}
	}
	if got := sshDeniedHint(said, "", "build-box", "shell"); !strings.Contains(got, "nfltr access allow <this machine> build-box/shell") {
		t.Errorf("a machine with no organisation name, service shell:\n%s", got)
	}
	for _, said := range []string{"", "Connection closed by UNKNOWN port 65535\n", "Host key verification failed.\n", `{"event":"error","code":"e2ee_client_refused"}` + "\n"} {
		if got := sshDeniedHint(said, "laptop", "build-box", "ssh"); got != "" {
			t.Errorf("after %q: %q, want no hint", said, got)
		}
	}
}

// TestSSHDeniedCross: on another organisation's machine the next step is a
// key, never nfltr access allow: a rule there names its own members.
func TestSSHDeniedCross(t *testing.T) {
	t.Parallel()
	got := sshDeniedCross("db-1", "ssh")
	for _, want := range []string{"db-1/ssh", "\n  cat ~/.ssh/id_ed25519.pub\n", "ssh-keygen -t ed25519", "authorized_keys", "run this again"} {
		if !strings.Contains(got, want) {
			t.Errorf("the hint names no %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "access allow") {
		t.Errorf("the hint names a rule that would give this machine no shell:\n%s", got)
	}
}

// TestSSHLoginNext: nfltr serve --ssh says at its start who gets a shell
// and the command that lets a machine in, with this machine's and the
// service's names, and whether a key logs in too.
func TestSSHLoginNext(t *testing.T) {
	t.Parallel()
	for keys, want := range map[bool]string{true: "and for the keys in authorized_keys", false: "no key in authorized_keys, so nobody else"} {
		got := sshLoginNext("build-box", "ssh", keys)
		for _, want := range []string{"nfltr access allow <client> build-box/ssh", "as the user running this command", "all all/*", want} {
			if !strings.Contains(got, want) {
				t.Errorf("keys %v: the line names no %q:\n%s", keys, want, got)
			}
		}
	}
}

// fakeShellRules records what orgLogin asks of the machine's rules.
type fakeShellRules struct {
	asked   orgid.Checked
	service string
	err     error
	changed chan struct{}
}

func (f *fakeShellRules) CheckShell(c orgid.Checked, service string, now time.Time) (time.Time, error) {
	f.asked, f.service = c, service
	return now.Add(time.Hour), f.err
}

func (f *fakeShellRules) Changed() <-chan struct{} { return f.changed }

// TestOrgLoginAsksTheShellRuleOfTheHandedCaller: the SSH server's login
// with no key asks the machine's shell rule (orgmachine CheckShell: a rule
// naming the caller, the machine and the service) of the caller the agent
// handed over, for the service served, and passes its refusal on.
func TestOrgLoginAsksTheShellRuleOfTheHandedCaller(t *testing.T) {
	t.Parallel()
	f := &fakeShellRules{changed: make(chan struct{})}
	o := orgLogin(f, "ssh")
	now := time.Now()
	until, err := o.Check(sshd.Caller{Machine: "laptop", Person: "ann@example.com", Groups: []string{"all", "ops"}, Service: "ssh"}, now)
	if err != nil || !until.Equal(now.Add(time.Hour)) {
		t.Fatalf("until %v, %v", until, err)
	}
	if f.asked.Name != "laptop" || f.asked.Person != "ann@example.com" || strings.Join(f.asked.Groups, ",") != "all,ops" || f.service != "ssh" || o.Service != "ssh" {
		t.Fatalf("asked of %+v for %q (server's service %q)", f.asked, f.service, o.Service)
	}
	if o.Changed() != (<-chan struct{})(f.changed) {
		t.Fatal("not the machine's change signal")
	}
	f.err = &orgid.NoShellRuleError{Client: "laptop", Machine: "build-box", Service: "ssh"}
	if _, err := o.Check(sshd.Caller{Machine: "laptop", Service: "ssh"}, now); err == nil || !strings.Contains(err.Error(), "nfltr access allow laptop build-box/ssh") {
		t.Fatalf("the rules' refusal: %v, want it passed on with its command", err)
	}
}

// TestTeeStderrKeepsTheTail: the command's stderr is kept for the hint,
// its last bytes when it said more than sshStderrTail.
func TestTeeStderrKeepsTheTail(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	cmd := exec.Command("sh", "-c", `i=0; while [ $i -lt 200 ]; do echo "a line of ssh's debug output, number $i" >&2; i=$((i+1)); done; echo "Permission denied (publickey)." >&2; exit 255`)
	end := teeStderr(cmd)
	err := cmd.Run()
	said := end()
	if ee, ok := errors.AsType[*exec.ExitError](err); !ok || ee.ExitCode() != 255 {
		t.Fatalf("the command: %v, want exit 255", err)
	}
	if len(said) > sshStderrTail || !strings.HasSuffix(said, "Permission denied (publickey).\n") {
		t.Fatalf("kept %d bytes ending %q, want at most %d ending with the refusal", len(said), said[max(0, len(said)-40):], sshStderrTail)
	}
}
