// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !nfltr_teststep

package teststep

import "time"

// Here marks a point between two state writes; the release ignores it.
func Here(string) {}

// AnswerWait is zero: orgenrol.AnswerWait.
func AnswerWait() time.Duration { return 0 }
