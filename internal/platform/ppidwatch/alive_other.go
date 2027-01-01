// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package ppidwatch

// processAlive has no cheap probe here: an owner is never reported gone.
func processAlive(int) bool { return true }
