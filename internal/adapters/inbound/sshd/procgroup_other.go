// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package sshd

import (
	"os"
	"os/exec"

	"golang.org/x/crypto/ssh"
)

// ownSession is a no-op where there are no process groups.
func ownSession(*exec.Cmd) {}

// killGroup kills p alone where there are no process groups.
func killGroup(p *os.Process) { _ = p.Kill() }

// killForeground is a no-op where there are no terminals' process groups.
func killForeground(*os.File) {}

func signalGroup(*os.Process, ssh.Signal) {}
