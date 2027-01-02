// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package sshd

import (
	"bufio"
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// A client sends one window-change for every step of a window that is
// dragged larger. An open shell takes each of them: the terminal gets the
// new size, and what is typed after them still arrives. (RFC 4254 6.7;
// x/crypto/ssh stops reading the whole connection once 16 requests of a
// channel wait to be read.)
func TestShellTakesWindowChanges(t *testing.T) {
	t.Parallel()
	srv, err := New(Config{NoAuth: true, Shell: "/bin/sh", HostSigner: testSigner(t)})
	if err != nil {
		t.Fatal(err)
	}
	c, err := ssh.Dial("tcp", serveOn(t, srv), &ssh.ClientConfig{
		User: "u", HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test only
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RequestPty("xterm", 24, 80, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		t.Fatal(err)
	}
	in, err := s.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	lines := make(chan string, 1024)
	go func() {
		defer close(lines)
		r := bufio.NewReader(out)
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			lines <- strings.TrimSpace(l)
		}
	}()
	// says types command and waits for the line want, false after 20 s.
	says := func(command, want string) (seen []string, ok bool) {
		if _, err := io.WriteString(in, command+"\n"); err != nil {
			t.Fatal(err)
		}
		bound := stalltest.After(20 * time.Second) //realclock: a real shell on a real terminal
		for {
			select {
			case l, open := <-lines:
				if !open {
					return seen, false
				}
				if seen = append(seen, l); strings.HasSuffix(l, want) && !strings.Contains(l, "$((") {
					return seen, true
				}
			case <-bound:
				return seen, false
			}
		}
	}
	if seen, ok := says("echo up$((1+1))", "up2"); !ok {
		t.Fatalf("the shell did not start: %q", seen)
	}
	for i := range 40 {
		if err := s.WindowChange(30+i, 100+i); err != nil {
			t.Fatal(err)
		}
	}
	if seen, ok := says("echo still$((1+1))", "still2"); !ok {
		t.Fatalf("after 40 window changes nothing typed arrives any more: the shell said %q", seen)
	}
	if seen, ok := says("stty size", "69 139"); !ok {
		t.Fatalf("the terminal did not take the new size 69x139: %q", seen)
	}
}
