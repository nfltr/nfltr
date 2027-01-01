// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin

package agent

import "syscall"

// readTCP: no connection information is read here; the connection counts.
func readTCP(syscall.Conn, *PathLeg) bool { return true }
