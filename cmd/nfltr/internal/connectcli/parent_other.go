// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows && !linux

package connectcli

// armParentDeathSignal: no kernel parent-death signal here; the pid poll
// covers it.
func armParentDeathSignal(func()) bool { return false }
