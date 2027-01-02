// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package envhandoff

import (
	"errors"
	"os"
)

// Pipe is unavailable here: only Linux runs a launch wrapper.
func Pipe([]string) (*os.File, []string, func(), func(), error) {
	return nil, nil, nil, nil, errors.New("env handoff needs a unix platform")
}
