// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build race

package anonshare

// raceOn: the race detector's own memory per goroutine counts in a
// memory measure (TestCarrierMemory).
const raceOn = true
