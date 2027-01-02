// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !unix && !windows

package laptop

import "time"

func cpuTime() (time.Duration, bool) { return 0, false }
