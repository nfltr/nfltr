// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package sshd

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// A client's signal (RFC 4254 6.9) reaches the command that runs.
func TestARunningCommandGetsSignals(t *testing.T) {
	t.Parallel()
	r := newRules(true)
	c, err := dialOrg(t, orgServer(t, r, ""), laptopHandoff())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	s := session(t, c)
	p := fifo(t, "held")
	if err := s.Start("trap 'exit 7' USR1; exec 3>" + p + "; echo up >&3; while :; do sleep 0.01; done"); err != nil {
		t.Fatal(err)
	}
	gone := alive(t, p)
	if err := s.Signal(ssh.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	select {
	case <-gone:
	case <-stalltest.After(20 * time.Second): //realclock: a real command
		t.Fatal("the command did not get the signal")
	}
	var exit *ssh.ExitError
	if err := s.Wait(); !errors.As(err, &exit) || exit.ExitStatus() != 7 {
		t.Fatalf("the command ended with %v, want its own exit 7 at SIGUSR1", err)
	}
}
