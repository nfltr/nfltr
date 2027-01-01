// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package plugin

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
)

// run runs path with this process's stdio and environment and returns its
// exit code. Windows has no exec: the console delivers Ctrl+C to both
// processes, so this one only ignores it and waits.
func run(path string, argv []string) (int, error) {
	signal.Ignore(os.Interrupt)
	cmd := exec.Command(path, argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	if err != nil {
		return 0, fmt.Errorf("run %s: %w", path, err)
	}
	return 0, nil
}
