// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin

package sshd

import (
	"os"
	"os/exec"
)

// setWinSize is a no-op on unsupported platforms.
func setWinSize(_ *os.File, _, _ uint32) {}

// setProcAttr is a no-op on unsupported platforms.
func setProcAttr(_ *exec.Cmd) {}
