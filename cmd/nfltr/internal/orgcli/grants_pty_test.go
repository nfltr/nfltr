// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package orgcli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/ptypair"
)

// approve's question is answered on a real controlling terminal, never on
// stdin: a child whose stdin says one thing and whose
// terminal another takes the terminal's answer.
func TestTTYConfirmReadsTheTerminalNotStdin(t *testing.T) {
	if os.Getenv("ORGCLI_TTY_CHILD") == "1" {
		ok, err := ttyConfirm("Approve? [y/N] ")
		fmt.Printf("\nconfirm=%v err=%v\n", ok, err)
		return
	}
	for _, c := range []struct {
		stdin, tty string
		want       bool
	}{{"y\n", "n\n", false}, {"n\n", "y\n", true}, {"yes\n", "\n", false}} {
		master, slave, err := ptypair.Open()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestTTYConfirmReadsTheTerminalNotStdin$") // #nosec G204 -- this test binary
		cmd.Env = append(os.Environ(), "ORGCLI_TTY_CHILD=1")
		// Files, not pipes: Wait then waits for no copy (a grandchild
		// holding a pipe would hold Wait).
		dir := t.TempDir()
		in, outf := dir+"/in", dir+"/out"
		if err := os.WriteFile(in, []byte(c.stdin), 0o600); err != nil {
			t.Fatal(err)
		}
		inf, err := os.Open(in)
		if err != nil {
			t.Fatal(err)
		}
		defer inf.Close() //nolint:errcheck
		of, err := os.Create(outf)
		if err != nil {
			t.Fatal(err)
		}
		defer of.Close() //nolint:errcheck
		cmd.Stdin, cmd.Stdout = inf, of
		cmd.ExtraFiles = []*os.File{slave} // fd 3: the controlling terminal
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 3}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_ = slave.Close()
		// Answer once the prompt is on the terminal, then keep reading it:
		// the child's last close of the terminal waits for its output
		// (the prompt, the echo) to drain.
		r := bufio.NewReader(master)
		if _, err := r.ReadString(' '); err != nil {
			t.Fatal(err)
		}
		if _, err := master.WriteString(c.tty); err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = io.Copy(io.Discard, r) }()
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("child: %v", err)
			}
		case <-time.After(time.Minute): // a bound against a hang only
			_ = cmd.Process.Kill()
			t.Fatal("the child did not answer")
		}
		_ = master.Close()
		out, _ := os.ReadFile(outf)
		if want := fmt.Sprintf("confirm=%v err=<nil>", c.want); !strings.Contains(string(out), want) {
			t.Errorf("stdin %q, terminal %q: %q, want %s", c.stdin, c.tty, out, want)
		}
	}
}
