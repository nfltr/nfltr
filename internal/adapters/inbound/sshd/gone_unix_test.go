// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package sshd

import (
	"io"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// A client that goes away with a shell open on a terminal (a closed laptop,
// a lost network) ends that shell, as a hang-up does under OpenSSH: else
// each such session leaves a shell and its terminal behind for as long as
// the machine runs.
func TestClientGoneEndsAShellOnATerminal(t *testing.T) {
	t.Parallel()
	served := make(chan struct{})
	r := newRules(true)
	c, err := dialOrgServed(t, orgServer(t, r, ""), laptopHandoff(), served)
	if err != nil {
		t.Fatal(err)
	}
	s := session(t, c)
	if err := s.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	in, err := s.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	p := fifo(t, "held")
	// The shell itself holds the pipe and then waits for its next command.
	if _, err := io.WriteString(in, "exec 3>"+p+"; echo up >&3\n"); err != nil {
		t.Fatal(err)
	}
	gone := alive(t, p)
	_ = c.Close()
	<-served
	select {
	case <-gone:
	case <-stalltest.After(20 * time.Second): //realclock: a real shell on a real terminal
		t.Fatal("the shell still waits on its terminal 20 s after its client went away")
	}
}
