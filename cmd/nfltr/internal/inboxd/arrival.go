// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"os"
	"path/filepath"
	"sync"
	"time"
)

// arrivals counts this process's transfers that arrive, by their inbox's note
// of them: a file whose time is that of the last bytes, there while one arrives.
// The inbox may be served by one process and nfltr's own agent by another; one
// that was killed leaves a note that is soon too old.
var arrivals = struct {
	sync.Mutex
	n map[string]int
}{n: map[string]int{}}

// Arrival is one transfer that arrives.
type Arrival struct {
	Path string // "": of no inbox
	mu   sync.Mutex
	on   bool
	at   time.Time // of the last note
}

// Begin: the transfer was admitted, and its files come.
func (a *Arrival) Begin() {
	if a.Path == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.on {
		return
	}
	a.on = true
	arrivals.Lock()
	arrivals.n[a.Path]++
	arrivals.Unlock()
	a.note(time.Now())
}

// Bytes: some came.
func (a *Arrival) Bytes() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if now := time.Now(); a.on && now.Sub(a.at) >= time.Second {
		a.note(now)
	}
}

func (a *Arrival) note(now time.Time) {
	a.at = now
	arrivals.Lock()
	defer arrivals.Unlock()
	if os.Chtimes(a.Path, now, now) != nil {
		_ = os.MkdirAll(filepath.Dir(a.Path), 0o700)                                   // nosemgrep: incorrect-default-permission -- a directory, owner only
		if f, err := os.OpenFile(a.Path, os.O_CREATE|os.O_WRONLY, 0o600); err == nil { // #nosec G304 -- beside this user's config
			_ = f.Close()
			_ = os.Chtimes(a.Path, now, now)
		}
	}
}

// End: it landed, or its receive ended.
func (a *Arrival) End() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.on {
		return
	}
	a.on = false
	arrivals.Lock()
	defer arrivals.Unlock()
	if arrivals.n[a.Path]--; arrivals.n[a.Path] == 0 {
		delete(arrivals.n, a.Path)
		_ = os.Remove(a.Path)
	}
}
