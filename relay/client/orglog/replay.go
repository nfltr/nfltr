// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import "errors"

// Refusal is a line of a member log this release's rule refuses.
type Refusal struct {
	Line  int    // its place in the lines given, from 1
	N     uint64 // its place in the log; 0 with Op "": the line does not parse
	Op    string
	Err   error
	After int // how many of the lines build on it, and so are not taken either
}

// Replay reads lines, a log's sequenced entries (SplitFile), by this
// release's rule, as a holder that reads them at its start does: the last
// entry of the chain it takes, and the lines off that chain, less the ones
// that build on another of them. It needs no clock and changes nothing.
func Replay(lines [][]byte) (head uint64, refused []Refusal, err error) {
	if len(lines) == 0 {
		return 0, nil, errors.New("orglog: no entry: this is no organisation's member log")
	}
	g, err := Parse(lines[0])
	if err != nil {
		return 0, nil, err
	} else if g.Op != OpGenesis {
		return 0, nil, errors.New("orglog: its first entry is no genesis: this is no organisation's member log")
	}
	l := New(g.id)
	errs := make([]error, len(lines))
	for i, line := range lines {
		errs[i] = l.Merge(line)
	}
	on := map[string]bool{ZeroID: true}
	for _, e := range l.result().chain {
		on[e.id], head = true, e.N
	}
	off := map[string]int{} // an entry off the chain -> its refusal's place, or the one's it builds on
	for i, line := range lines {
		e, err := Parse(line)
		if err != nil { // its id is not known, so what builds on it is a refusal of its own
			refused = append(refused, Refusal{Line: i + 1, Err: err})
			continue
		}
		if on[e.id] {
			continue
		}
		if r, ok := off[e.Prev]; ok {
			refused[r].After++
			off[e.id] = r
			continue
		}
		switch err := errs[i]; {
		case err != nil:
		case !on[e.Prev]:
			errs[i] = errors.New("the entry it follows was not taken")
		case l.Valid(e.id):
			errs[i] = errors.New("another entry was taken after the same one first")
		default:
			errs[i] = l.why(e)
		}
		off[e.id] = len(refused)
		refused = append(refused, Refusal{Line: i + 1, N: e.N, Op: e.Op, Err: errs[i]})
	}
	return head, refused, nil
}
