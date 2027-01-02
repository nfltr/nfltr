// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build relaytrace

package anonshare

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// The timeline (relaytrace tag, RELAYTRACE_TIMELINE=<file>): each carrier
// event a measurement needs to tell why a share stalled, on the wall clock
// (which timer fired, which ack was late). Off without
// the tag (timeline_off.go).
var timeline struct {
	once sync.Once
	mu   sync.Mutex
	f    *os.File
}

func timelineFile() *os.File {
	timeline.once.Do(func() {
		if p := os.Getenv("RELAYTRACE_TIMELINE"); p != "" {
			timeline.f, _ = os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- the measurement's own file
		}
	})
	return timeline.f
}

// tlm is a carrier event of the timeline (which carrier, Select's verdict,
// a spare's dial): why a UDP-open leg ran on TCP.
func tlm(ev string, args ...any) {
	if timelineFile() == nil {
		return
	}
	timeline.mu.Lock()
	defer timeline.mu.Unlock()
	_, _ = fmt.Fprintf(timeline.f, "%s M %s %s\n", time.Now().Format("15:04:05.000"), ev, fmt.Sprint(args...))
}
