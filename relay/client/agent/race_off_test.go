// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !race

package agent

// raceDetector: the tests run under the race detector, where a goroutine
// and its memory cost several times as much.
const raceDetector = false
