// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build nfltr_teststep

package config

import "os"

// A test's binary signs in where NFLTR_TEST_SIGNUP says, never at nfltr.xyz.
func init() {
	if u := os.Getenv("NFLTR_TEST_SIGNUP"); u != "" {
		loginSignupURL = u
	}
}
