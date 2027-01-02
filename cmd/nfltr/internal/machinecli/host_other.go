// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin

package machinecli

// osMachineID: no machine id read on this system, so no copy is noticed.
func osMachineID() string { return "" }
