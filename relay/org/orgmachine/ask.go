// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgmachine

import (
	"sync"
	"time"
)

const (
	// askAfter: a machine whose keeper heard the relay's list this long ago
	// or longer asks before it admits. A working long-poll answers well
	// within it (orgenrol's pollWait, twice).
	askAfter = time.Minute
	// askWait bounds what an admission waits for that ask: below the 3 s a
	// direct connection's handshake may stand still.
	askWait = 2 * time.Second
	// askAgain: an ask that got no answer is not made again for this long,
	// so a machine without its relay holds one admission up, not each.
	askAgain = 30 * time.Second
)

// asker asks the relay for the newest lists before an admission by lists
// that may be old: a machine that slept, or whose relay was away, holds
// those of when it last heard (spec/RelayRestored.tla W_OlderUnseen). Its
// times are the wall clock's: the monotonic one stands still in a sleep.
type asker struct {
	mu           sync.Mutex
	ask          func()
	heard, asked time.Time
	asking       chan struct{} // closed once the running ask returned; nil: none runs
}

// AskFirst has CheckClient call ask, which reads the relay and calls Heard,
// before it admits anyone by lists last heard of a minute ago or more. It
// waits at most 2 s; without an answer m admits by what it holds. An
// ask that runs has returned when AskFirst does (nil: no more is made).
func (m *Machine) AskFirst(ask func()) {
	m.asker.mu.Lock()
	m.asker.ask = ask
	asking := m.asker.asking
	m.asker.mu.Unlock()
	if asking != nil {
		<-asking
	}
}

// Heard says that m holds all the relay's list held at the time at.
func (m *Machine) Heard(at time.Time) {
	m.asker.mu.Lock()
	defer m.asker.mu.Unlock()
	m.asker.heard = at.Round(0)
}

// within is whether at lies less than d before now; a clock put back is not.
func within(at, now time.Time, d time.Duration) bool {
	since := now.Sub(at)
	return since >= 0 && since < d
}

// first asks when it must, and waits for the ask.
func (a *asker) first() {
	now := time.Now().Round(0)
	a.mu.Lock()
	if a.ask == nil || within(a.heard, now, askAfter) || a.asking == nil && within(a.asked, now, askAgain) {
		a.mu.Unlock()
		return
	}
	if a.asking == nil {
		done, ask := make(chan struct{}), a.ask
		a.asking, a.asked = done, now
		go func() {
			ask()
			a.mu.Lock()
			a.asking = nil
			a.mu.Unlock()
			close(done)
		}()
	}
	asking, wait := a.asking, askWait-now.Sub(a.asked)
	a.mu.Unlock()
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-asking:
	case <-t.C:
	}
}
