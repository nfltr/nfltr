// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package sshd

import (
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The machine's key, given to nfltr in its environment, reaches no command
// and no shell of a session: who may log in is not who may be the machine.
func TestSessionsDoNotGetTheMachinesKey(t *testing.T) {
	//serial: sets the process's environment
	t.Setenv("NFLTR_MACHINE_KEY", "the-key")
	t.Setenv("SSHD_TEST_KEPT", "kept")
	const show = `echo "$SSHD_TEST_KEPT:$NFLTR_MACHINE_KEY."`
	r := newRules(true)
	c, err := dialOrg(t, orgServer(t, r, ""), laptopHandoff())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	out, err := session(t, c).Output(show)
	if err != nil || string(out) != "kept:.\n" {
		t.Errorf("a command says %q, %v", out, err)
	}
	s := session(t, c)
	if err := s.RequestPty("xterm", 24, 80, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		t.Fatal(err)
	}
	s.Stdin = strings.NewReader(show + "\nexit\n")
	shell, err := s.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	said, _ := io.ReadAll(shell)
	if !strings.Contains(string(said), "kept:.") || strings.Contains(string(said), "the-key") {
		t.Errorf("a shell says %q", said)
	}
}
