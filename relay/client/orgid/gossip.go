// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// A machine's side of the head exchange of member sessions (relay
// client/orggossip): its head, the entries a peer may lack, and
// the taking and keeping of what a peer sent.

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/nfltr/nfltr/relay/client/orggossip"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// gossipOf is the Gossip of a verifier, the CRL of issuers held and its
// checkpoint.
func (v *Verifier) gossipOf(issuers []byte) orggossip.Gossip {
	v.mu.Lock()
	defer v.mu.Unlock()
	g := orggossip.Gossip{Issuers: issuers}
	if v.log != nil {
		g.Head, g.N = v.log.Head()
		g.Org = v.log.Org()
	}
	if v.cp != nil {
		g.Checkpoint = v.cp.Line()
	}
	g.Revokes = v.gossipRevokes()
	return g
}

// GossipLines are the entries of v's log a peer at head (id, n) may lack:
// none when it is v's head; else those at or above the lower of the two
// heads' n, lowest first (prefixes before what they carry), at most
// orggossip.MaxGossipEntries and what one frame carries.
func (v *Verifier) GossipLines(head string, n uint64) [][]byte {
	return v.gossipLines(head, n, gossipLineBytes)
}

func (v *Verifier) gossipLines(head string, n uint64, budget int) [][]byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.log == nil {
		return nil
	}
	h, mine := v.log.Head()
	if h == head {
		return nil
	}
	from := min(n, mine)
	es := heldEntries(v.log)
	var lines [][]byte
	var last []heldEntry
	sent := map[string]bool{}
	send := func(e heldEntry) {
		if !sent[e.id] && e.N >= from {
			lines = append(lines, e.line)
		}
		sent[e.id] = true
	}
	// What counts first: a member's key signs any number of entries that deny
	// nothing, and a removal is not to wait behind them. Then what counts and
	// follows refused ones, each with those, the fewest first; then the rest.
	past := []heldEntry{}
	for _, e := range es {
		switch {
		case e.id != h && !v.log.Valid(e.id):
			last = append(last, e)
		case e.refused == 0:
			send(e)
		default:
			past = append(past, e)
		}
	}
	byID := map[string]heldEntry{}
	for _, e := range es {
		byID[e.id] = e
	}
	slices.SortStableFunc(past, func(a, b heldEntry) int { return a.refused - b.refused })
	for _, e := range past {
		way := []heldEntry{}
		for p, ok := e, true; ok && !sent[p.id]; p, ok = byID[p.Prev] {
			way = append(way, p)
		}
		for _, p := range slices.Backward(way) {
			send(p)
		}
	}
	for _, e := range last {
		send(e)
	}
	return frameLines(lines, budget)
}

// heldEntry is an entry a log holds; refused is how many of its prefix and
// itself count for nothing (orglog Valid).
type heldEntry struct {
	*orglog.Entry
	id      string
	line    []byte
	refused int
}

// heldEntries is l's entries, lowest first, as they were handed at one position.
func heldEntries(l *orglog.Log) []heldEntry {
	es := []heldEntry{}
	for _, line := range l.Lines() {
		if e, err := orglog.Parse(line); err == nil {
			es = append(es, heldEntry{Entry: e, id: e.ID(), line: line})
		}
	}
	slices.SortStableFunc(es, func(a, b heldEntry) int { return cmp.Compare(a.N, b.N) })
	n := map[string]int{}
	for i, e := range es {
		es[i].refused = n[e.Prev]
		if !l.Valid(e.id) {
			es[i].refused++
		}
		n[e.id] = es[i].refused
	}
	return es
}

// TakeGossip takes a session peer's entries, CRL of issuers and checkpoint
// (Verifier.HoldLog, TakeIssuerCRL, TakeCheckpoint: only what the root or
// an admin signed counts; a peer's entry is held, never chosen for the
// chain), keeps what it took (KeepGossip) and signals Changed, so open
// sessions are checked again.
func (m *Identity) TakeGossip(lines [][]byte, issuers, checkpoint []byte) (bool, error) {
	return m.take(false, lines, issuers, checkpoint)
}

// TakeSequenced takes the member log's chain as the issuer published it
// (its mailbox's message: the sequencer's channel) and the checkpoint it
// carries: as TakeGossip, except that the chain v admits from grows by
// these entries, in their order (Verifier.TakeLog).
func (m *Identity) TakeSequenced(lines [][]byte, checkpoint []byte) (bool, error) {
	return m.take(true, lines, nil, checkpoint)
}

func (m *Identity) take(sequenced bool, lines [][]byte, issuers, checkpoint []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	logFile, newIssuers, changed, err := keepGossip(m.dir, m.ver, sequenced, lines, issuers, m.issuers, checkpoint, time.Now())
	if logFile != nil {
		m.logFile = logFile
	}
	if newIssuers {
		m.issuers = issuers
	}
	if changed {
		m.signal()
	}
	return changed, err
}

// Gossip is m's head and CRL of issuers (ExchangeHeads).
func (m *Identity) Gossip() orggossip.Gossip {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ver.gossipOf(m.issuers)
}

// GossipLines is Verifier.GossipLines of m's verifier.
func (m *Identity) GossipLines(head string, n uint64) [][]byte { return m.ver.GossipLines(head, n) }

// Gossip is v's head and the CRL of issuers held (issuers: the bytes the
// caller took; ExchangeHeads).
func (v *Verifier) Gossip(issuers []byte) orggossip.Gossip { return v.gossipOf(issuers) }

// KeepGossip takes a session peer's lines (Verifier.HoldLog: held, never
// chosen), a CRL of issuers and a checkpoint into v, in that order (a
// checkpoint is taken only when v holds what it names), and writes what
// it took to dir (LogFile: every entry v holds, the sequenced ones in
// their order and the peers' apart; IssuersFile; CheckpointFile; the
// numbers a checkpoint names, MarksFile), for a
// machine identity's TakeGossip (held: the CRL of issuers it took last).
// It returns the log file's new bytes (nil: unchanged). A competing entry
// it took and refuses is in err (orglog.ErrFork, Verifier.LogForks),
// once, when the lines brought it.
func KeepGossip(dir string, v *Verifier, lines [][]byte, issuers, held, checkpoint []byte, now time.Time) (logFile []byte, newIssuers, changed bool, err error) {
	return keepGossip(dir, v, false, lines, issuers, held, checkpoint, now)
}

// KeepSequenced is KeepGossip for lines of the sequencer's channel (the
// issuer's log mailbox, an enrolment's answer: Verifier.TakeLog), for a
// machine identity's TakeSequenced.
func KeepSequenced(dir string, v *Verifier, lines [][]byte, issuers, held, checkpoint []byte, now time.Time) (logFile []byte, newIssuers, changed bool, err error) {
	return keepGossip(dir, v, true, lines, issuers, held, checkpoint, now)
}

func keepGossip(dir string, v *Verifier, sequenced bool, lines [][]byte, issuers, held, checkpoint []byte, now time.Time) (logFile []byte, newIssuers, changed bool, err error) {
	var errs, writes []error // writes: this end's failures to keep (orggossip.ErrNotKept)
	before := v.LogFileBytes()
	forks := v.LogForks()
	if len(lines) > 0 {
		take := v.HoldLog
		if sequenced {
			take = v.TakeLog
		}
		took, err := take(lines)
		errs = append(errs, err)
		changed = took
	}
	// keepLog writes the log when it changed: the merge and a checkpoint's
	// move of the chain are in memory, so a failed write is retried at the
	// next gossip.
	keepLog := func() {
		b := v.LogFileBytes()
		if b == nil || bytes.Equal(b, before) && !v.logUnkept.Load() {
			return
		}
		err := writeFile(filepath.Join(dir, LogFile), b)
		v.logUnkept.Store(err != nil)
		writes = append(writes, err)
		if err == nil {
			logFile, before = b, b
		}
	}
	keepLog()
	// The CRL of issuers and the checkpoint are written before v takes
	// them: a failed write leaves v as it was, so the next gossip retries.
	var wrote error
	keep := func(name string, b []byte) func() error {
		return func() error { wrote = writeFile(filepath.Join(dir, name), b); return wrote }
	}
	if issuers != nil && !bytes.Equal(issuers, held) {
		if v.KeepIssuerCRL(issuers, keep(IssuersFile, issuers)) == nil {
			newIssuers, changed = true, true
		}
		writes, wrote = append(writes, wrote), nil // a peer's refused one is no error
	}
	if checkpoint != nil {
		was := v.Newest()
		if took, _ := v.keepCheckpoint(checkpoint, now, keep(CheckpointFile, checkpoint)); took {
			changed = true
		}
		if v.Newest() != was { // also by one not taken: held on disk before any session is checked by it
			changed = true
			writes = append(writes, KeepMarks(dir, v, nil))
		}
		writes = append(writes, wrote)
		keepLog() // the checkpoint names the chain: the file keeps its order
	}
	if after := v.LogForks(); after != nil && (forks == nil || after.Error() != forks.Error()) {
		errs = append(errs, after)
	}
	if werr := errors.Join(writes...); werr != nil {
		errs = append(errs, fmt.Errorf("%w: %w", orggossip.ErrNotKept, werr))
	}
	return logFile, newIssuers, changed, errors.Join(errs...)
}
