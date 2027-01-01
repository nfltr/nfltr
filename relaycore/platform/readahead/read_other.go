// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package readahead

import "errors"

// readNow: unix only (New leaves rc nil elsewhere: a Read passes through).
func readNow(uintptr, []byte) (int, error) { return 0, errors.ErrUnsupported }

const unix = false
