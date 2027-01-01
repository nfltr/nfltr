// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !democlock

package democlock

import "time"

// On: a release build honours no clock file.
const On = false

// Skew is 0: a release build reads no clock file.
func Skew() time.Duration { return 0 }

// Changed is changed.
func Changed(changed <-chan struct{}) <-chan struct{} { return changed }
