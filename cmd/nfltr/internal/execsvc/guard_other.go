// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package execsvc

import (
	"os/exec"

	"github.com/nfltr/nfltr/internal/platform/procguard"
)

// command is argv run directly: no process groups here (the program's own
// children are its business, as on any end).
func command(argv []string) (*exec.Cmd, error) {
	// nosemgrep: dangerous-exec-command -- the operator's argv; the dialler adds no argument
	cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- as above
	procguard.ConfigureNewProcessGroup(cmd)
	return cmd, nil
}
