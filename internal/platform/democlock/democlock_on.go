// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build democlock

package democlock

import (
	"os"
	"strings"
	"time"
)

// On: this build honours Env.
const On = true

// Skew is the duration Env's file holds (no variable, no file, or
// unreadable: 0).
func Skew() time.Duration {
	p := os.Getenv(Env)
	if p == "" {
		return 0
	}
	b, _ := os.ReadFile(p) // #nosec G304 -- the test's own clock file
	d, _ := time.ParseDuration(strings.TrimSpace(string(b)))
	return d
}

// Changed is closed when changed is, or once the clock's skew is another
// than at the call (polled every 200 ms): a check that holds a session
// until a time looks again on the moved clock.
func Changed(changed <-chan struct{}) <-chan struct{} {
	if os.Getenv(Env) == "" {
		return changed
	}
	c, d := make(chan struct{}), Skew()
	go func() {
		defer close(c)
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-changed:
				return
			case <-t.C:
				if Skew() != d {
					return
				}
			}
		}
	}()
	return c
}
