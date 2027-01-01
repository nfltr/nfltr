// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package sshd

import (
	"bufio"
	"context"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// fifo is a named pipe: a reader of it reads the end once every process
// that holds it open for writing is gone, whoever reaps them.
func fifo(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// alive opens the pipe p that a command writes "up" to and holds, once it
// does, and returns what tells when no process holds it any more.
func alive(t *testing.T, p string) (gone <-chan struct{}) {
	t.Helper()
	f, err := os.Open(p) // waits for the writer
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	r := bufio.NewReader(f)
	if l, err := r.ReadString('\n'); err != nil || l != "up\n" {
		t.Fatalf("the command did not start: %q, %v", l, err)
	}
	end := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, r); close(end) }()
	return end
}

// kill-shell-only, kill-terminal-group-missed: a login whose rule goes ends
// with every process its command started: a child the shell waits for, and
// one in the terminal's foreground, a group of its own, that ignores the
// hang-up. (Until now only the shell itself was killed, and the child ran
// on after the access was gone.)
func TestEndedLoginEndsWhatItsCommandStarted(t *testing.T) {
	t.Parallel()
	const holds = `sh -c "trap '' HUP; exec 3>$P; echo up >&3; sleep 60; true"`
	for name, start := range map[string]func(t *testing.T, s *ssh.Session, p string) error{
		"no terminal": func(_ *testing.T, s *ssh.Session, p string) error { return s.Start("P=" + p + "; " + holds + "; true") },
		"terminal": func(t *testing.T, s *ssh.Session, p string) error {
			if err := s.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
				return err
			}
			in, err := s.StdinPipe()
			if err != nil {
				return err
			}
			if err := s.Shell(); err != nil {
				return err
			}
			_, err = io.WriteString(in, "P="+p+"\n"+holds+"\n")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRules(true)
			c, err := dialOrg(t, orgServer(t, r, ""), laptopHandoff())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close() //nolint:errcheck
			p := fifo(t, "held")
			if err := start(t, session(t, c), p); err != nil {
				t.Fatal(err)
			}
			gone := alive(t, p)
			r.change(false)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			select {
			case <-gone:
			case <-ctx.Done():
				t.Fatal("a process the command started runs on after the login's rule went")
			}
		})
	}
}

// A client that goes away by itself ends no command that has no terminal,
// as under OpenSSH (10.0: `ssh host 'sleep 1000'`, the client killed); a
// command that still writes gets SIGPIPE.
func TestClientGoneLeavesACommandWithNoTerminal(t *testing.T) {
	t.Parallel()
	served := make(chan struct{})
	r := newRules(true)
	c, err := dialOrgServed(t, orgServer(t, r, ""), laptopHandoff(), served)
	if err != nil {
		t.Fatal(err)
	}
	quiet, writes, in := fifo(t, "quiet"), fifo(t, "writes"), fifo(t, "in")
	t.Cleanup(func() { // a failed test leaves no command waiting for in
		if f, err := os.OpenFile(in, os.O_RDWR, 0); err == nil {
			_, _ = f.WriteString("\n")
			_ = f.Close()
		}
	})
	if err := session(t, c).Start("exec 3>" + quiet + "; echo up >&3; read w <" + in + "; echo $w >&3"); err != nil {
		t.Fatal(err)
	}
	if err := session(t, c).Start("exec 3>" + writes + "; echo up >&3; while echo more; do :; done"); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck
	q := bufio.NewReader(f)
	if l, err := q.ReadString('\n'); err != nil || l != "up\n" {
		t.Fatalf("the command did not start: %q, %v", l, err)
	}
	gone := alive(t, writes)
	_ = c.Close()
	<-served
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	select {
	case <-gone:
	case <-ctx.Done():
		t.Fatal("a command that writes to a client that is gone runs on")
	}
	if err := os.WriteFile(in, []byte("still\n"), 0); err != nil {
		t.Fatal(err)
	}
	if l, err := q.ReadString('\n'); err != nil || l != "still\n" {
		t.Fatalf("the quiet command did not run on: %q, %v", l, err)
	}
}
