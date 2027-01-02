// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"errors"
	"fmt"
)

// STRICT: rules only the sequencer had, which an issuer taken over could
// skip, held by every member that replays the log:
//
//   - a code or an invite lives at most MaxCodeLife from its own date;
//   - no code of the old form, no redeem of one, and no removal only the old
//     rule takes;
//   - a machine added has a name a certificate, an access rule and an address
//     can carry: a DNS label.
//
// They hold after the log's first entry of version 2 (State.Joint: a
// genesis of v2.1.146 or newer, or the first key change two keys sign). A
// member can refuse nothing that another member took, or their logs part
// there; no nfltr before v2.1.146 reads past such an entry, and none since
// sequences what these rules refuse, so no log holds an entry they stop at.
// What stands before it stays taken, and a machine keeps a name it had.
//
// The sequencer's fourth rule, no entry dated ahead (checkAhead), cannot be
// one of them. It compares with the time the entry is taken at, which the log
// does not hold: the only times in it are the signers' own dates, the
// entries before say no more than that the date is not too early (a log may be
// quiet for months), and the entries after it come too late, when others have
// built on it. So a member takes the date as the signer's word: it can end
// an open code or invite early, and give nobody anything.

// strict: the rules above hold for the entry that follows this state.
func (s *State) strict() bool { return s.Joint || s.asStrict }

// label reports whether name is a lowercase DNS label (orgpki.ValidLabel).
func label(name string) bool {
	for i := range len(name) {
		c := name[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && (c != '-' || i == 0 || i == len(name)-1) {
			return false
		}
	}
	return name != "" && len(name) <= 63
}

// Breach is an entry a log took that a rule refuses today.
type Breach struct {
	N      uint64
	Op, At string
	Why    error
	// Issuer: only the sequencer refuses such an entry, before the strict rules
	// and after (a date ahead).
	Issuer bool
}

// Breaches replays lines, a log's sequenced entries, and names what the
// strict rules would refuse had they held from its first entry, and each
// entry dated more than MaxEntryAhead after one that follows it, which only
// the sequencer refuses. All of them stay taken. from is the entry after
// which the strict rules hold, 0 while the log has none.
func Breaches(lines [][]byte) (from uint64, out []Breach, err error) {
	if _, _, err := Replay(lines); err != nil {
		return 0, nil, err
	}
	g, err := Parse(lines[0])
	if err != nil {
		return 0, nil, err
	}
	l := New(g.id)
	_ = l.Merge(lines...) // what it refuses, Replay names
	chain := l.result().chain
	st, parent, n := newState(), "", uint64(0)
	for i, e := range chain {
		as := st.clone()
		as.asStrict = true
		if from == 0 {
			clear(as.oddNames) // AGAIN: each entry with such a name, not the first alone
		}
		if _, err := as.apply(e, parent, n, l.verified); err != nil {
			out = append(out, Breach{N: e.N, Op: e.Op, At: e.At, Why: err})
		}
		for _, later := range chain[i+1:] {
			if e.at.After(later.at.Add(MaxEntryAhead)) {
				out = append(out, Breach{e.N, e.Op, e.At, fmt.Errorf("%w: entry %d, which follows it, is dated %s", errDatedAhead, later.N, later.At), true})
				break
			}
		}
		if _, err := st.apply(e, parent, n, l.verified); err != nil {
			return 0, nil, err // no chain has one
		}
		if from == 0 && st.Joint {
			from = e.N
		}
		parent, n = e.id, e.N
	}
	return from, out, nil
}

var errDatedAhead = errors.New("dated more than " + MaxEntryAhead.String() + " ahead")
