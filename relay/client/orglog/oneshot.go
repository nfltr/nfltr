// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

// When a one-shot key ends: an invite's, which signs a join, and a code's,
// which signs redeems (spec/rootheld/OneShotUse.tla). Every holder replays
// this rule from the log's first entry, so it can never be made stricter: a
// holder that refused an entry the others hold would leave the chain there.
// A use is taken only while its key is not cancelled, its maker still
// stands, and neither the use nor an entry since the key's own is dated past
// the key's expiry. The sequencer also holds the use to its own clock
// (Log.Append).

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"time"
)

// MaxEntryAhead is how far after the sequencer's clock an entry may be
// dated (a signer's clock running fast), and so how far past a one-shot
// key's expiry a date still counts as before it.
const MaxEntryAhead = time.Hour

// CodeExpired: the use, or an entry since the invite's or code's own, is
// dated past its expiry (CodeError.Why).
const CodeExpired = "expired"

// ErrDate: an entry dated more than MaxEntryAhead after the sequencer's
// clock (Append only).
var ErrDate = errors.New("orglog: the entry is dated ahead of the organisation's issuer")

// Time is the entry's date, by its signer's clock (At).
func (e *Entry) Time() time.Time { return e.at }

// checkAhead: the sequencer takes no entry dated more than MaxEntryAhead
// after its clock, so no wrong date ends an open invite or code.
func checkAhead(e *Entry, now time.Time) error {
	if e.at.After(now.Add(MaxEntryAhead)) { // AHEAD: the sequencer's half of the date rule
		return fmt.Errorf("%w: %s entry %d is dated %s, and the issuer's clock reads %s: set the clock that is wrong, this machine's or the issuer's, and run it again",
			ErrDate, e.Op, e.N, e.At, now.UTC().Format(time.RFC3339))
	}
	return nil
}

// dateMark: no entry after n is dated later than at (State.dates).
type dateMark struct {
	n  uint64
	at time.Time
}

// dated records the entry's date: s.dates keeps, by position, each entry
// dated later than every one after it.
func (s *State) dated(e *Entry) {
	i := len(s.dates)
	for i > 0 && !s.dates[i-1].at.After(e.at) {
		i--
	}
	s.dates = append(s.dates[:i], dateMark{e.N, e.at})
}

// latestSince is the latest date of the entries after position n (zero:
// there is none).
func (s *State) latestSince(n uint64) time.Time {
	i, _ := slices.BinarySearchFunc(s.dates, n+1, func(m dateMark, n uint64) int { return cmp.Compare(m.n, n) })
	if i == len(s.dates) {
		return time.Time{}
	}
	return s.dates[i].at
}

// lapsed reports whether date is past the expiry of a one-shot key by
// more than the allowance for a signer's clock.
func lapsed(date, expires time.Time) bool { return !date.Before(expires.Add(MaxEntryAhead)) }

// checkDates is nil while neither a use of o dated at nor an entry since
// o's own is dated past o's expiry (OneShotUse.tla NoUseAfterDate).
func (s *State) checkDates(o *oneShot, at time.Time) *CodeError {
	switch late := s.latestSince(o.n); {
	case lapsed(at, o.expires): // OWN: the use's own date
		return &CodeError{CodeExpired, o.entry, fmt.Sprintf("the %s ended at %s, before the use's own date", o.op, o.expires.UTC().Format(time.RFC3339))}
	case lapsed(late, o.expires): // SINCE: a use dated back behind a later entry
		return &CodeError{CodeExpired, o.entry, fmt.Sprintf("the %s ended at %s, and the log holds a later entry, of %s", o.op, o.expires.UTC().Format(time.RFC3339), late.UTC().Format(time.RFC3339))}
	}
	return nil
}

// stoppedInvite is why the invite o takes no join: cancelled, or its maker
// gone (the root that made it rotated out, the admin key undelegated or
// removed, or its person removed).
func (s *State) stoppedInvite(o *oneShot) *CodeError {
	if o.cancelled {
		return &CodeError{CodeCancelled, o.entry, "the invite was cancelled: ask for a new one"}
	}
	if o.by == s.Root {
		return nil
	}
	a, admin := s.Admins[o.by]
	if !admin || s.Removed[o.by] || s.Undelegated[o.by] || s.RemovedPersons[a.Person] { // MAKER: an invite ends with its maker's authority
		return &CodeError{CodeMakerGone, o.entry, fmt.Sprintf("the invite's maker %s was removed, undelegated or rotated out: ask for a new invite", short(o.by))}
	}
	return nil
}

// CheckJoin is nil when the log's rule takes a join the invite key (its
// KeyID) signs on this state, dates aside, else a *CodeError: what the
// sequencer answers.
func (s *State) CheckJoin(key string) error {
	o := s.oneShots[key]
	if o == nil || o.op != OpInvite {
		return &CodeError{CodeUnknown, "", "signed by no invite of the organisation's member log"}
	}
	if o.used {
		return &CodeError{CodeSpent, o.entry, "the invite was redeemed already"}
	}
	if err := s.stoppedInvite(o); err != nil {
		return err
	}
	return nil
}

// OpenInvites is the ids (their entries') of person's invites that still
// take a join at now, sorted: what a cancel names (CodeCancel).
func (s *State) OpenInvites(person string, now time.Time) []string {
	var ids []string
	for _, o := range s.oneShots {
		if o.op == OpInvite && o.person == person && !o.used && now.Before(o.expires) && s.stoppedInvite(o) == nil {
			ids = append(ids, o.entry)
		}
	}
	slices.Sort(ids)
	return ids
}

// OneShotAt is the position of the entry that made the one-shot key (an
// invite's or a code's) whose KeyID is key; 0: the log names none.
func (s *State) OneShotAt(key string) uint64 {
	if o := s.oneShots[key]; o != nil {
		return o.n
	}
	return 0
}
