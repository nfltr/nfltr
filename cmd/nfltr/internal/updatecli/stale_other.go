// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin

package updatecli

// procExe is not known here: nfltr update lists no process.
func procExe(int) string { return "" }
