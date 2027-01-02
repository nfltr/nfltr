// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !relaytrace

package anonshare

// tlm is the timeline's carrier event (timeline_on.go); a no-op without relaytrace.
func tlm(string, ...any) {}
