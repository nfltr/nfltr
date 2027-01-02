// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orggossip

import "time"

// napMost bounds one timer of a held session: timers run on the monotonic
// clock, which stands still while the machine sleeps, and an admission's
// end is on the wall clock.
const napMost = time.Minute

// Nap is how long to wait before the clock is read again for an end at
// until: until then, or a minute.
func Nap(until, now time.Time) time.Duration { return min(until.Round(0).Sub(now.Round(0)), napMost) }

// Hold ends a session at its admission's end: cut (expired) at until by now,
// the wall clock, at most a minute late after the machine slept; or (not
// expired) at a change (changed closed) after which check refuses it. A
// change check still passes moves until (Enrol.tla NoExpiredSession and
// RevocationBound: mutants no-expiry-timer, no-cut-on-update). next returns
// the channel of the change after the one just taken; take changed before
// the check that admitted the session, so a change between the two is not
// missed. It returns when done is closed or after cut.
func Hold(until time.Time, changed <-chan struct{}, next func() <-chan struct{}, check func(now time.Time) (time.Time, error), cut func(expired bool), done <-chan struct{}, now func() time.Time) {
	t := time.NewTimer(Nap(until, now()))
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			if n := now(); !n.Round(0).Before(until.Round(0)) {
				cut(true)
				return
			}
		case <-changed:
			changed = next()
			u, err := check(now())
			if err != nil {
				cut(false)
				return
			}
			until = u
		}
		t.Reset(Nap(until, now()))
	}
}
