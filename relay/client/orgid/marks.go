// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgaudit"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// MarksFile holds the newest CRL number and status time a machine took,
// the newest ThisUpdate it saw, and the highest number of each list the
// root signs it was shown (Verifier.Newest), under the root it pins.
// A fresh process takes them as floors
// (LoadMarks): the relay's older list or status is refused also after a
// restart, when the verifier holds none (crl.der lapsed, a client
// keeps no status.json), and a clock set back before the newest list
// taken admits no one. A rotation starts them again (another root). They
// guard against the relay, not against a process of the machine's user,
// which can rewrite every file of the directory.
const MarksFile = "marks.json"

// marksLock serialises the processes that write MarksFile.
const marksLock = "marks.lock"

// clockSkew is how far the machine's clock may run behind the issuer's
// (the ThisUpdate of the newest list taken) before checks fail closed.
const clockSkew = 5 * time.Minute

type marks struct {
	Root           string    `json:"root"`               // the root's fingerprint they are under
	CRL            int64     `json:"crl"`                // the newest CRL's number
	Seen           time.Time `json:"seen"`               // the newest CRL's ThisUpdate: the clock's floor
	SeenCRL        int64     `json:"seen_crl,omitempty"` // that CRL's number (0: a file of before it was kept)
	orglog.Numbers           // the root's lists (rules, version)
	Status         time.Time `json:"status"` // the newest status's At
}

// with is m and o together, the newest of each; m when o is another root's.
func (m marks) with(o marks) marks {
	if o.Root != m.Root {
		return m
	}
	if o.SeenCRL > m.SeenCRL { // the newer list's date is the floor, an earlier one too (Verifier.KeepCRL)
		m.Seen, m.SeenCRL = o.Seen, o.SeenCRL
	} else if o.SeenCRL == m.SeenCRL {
		m.Seen = maxTime(m.Seen, o.Seen)
	}
	m.CRL, m.Status, m.Numbers = max(m.CRL, o.CRL), maxTime(m.Status, o.Status), m.Max(o.Numbers)
	return m
}

// readMarks is dir's MarksFile and its bytes; zero and nil when there is
// none.
func readMarks(dir string) (m marks, b []byte, err error) {
	b, err = readOptional(filepath.Join(dir, MarksFile))
	if err != nil || b == nil {
		return marks{}, nil, err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return marks{}, nil, fmt.Errorf("%s: %w", MarksFile, err)
	}
	return m, b, nil
}

// LoadMarks takes dir's MarksFile as v's and r's floors; none is no
// floor. One that does not parse fails it.
func LoadMarks(dir string, v *Verifier, r *Rules) error {
	m, b, err := readMarks(dir)
	if err != nil || b == nil {
		return err
	}
	if m.Root != Fingerprint(v.Root()) {
		return nil // another root's: a rotation since
	}
	v.mu.Lock()
	if m.SeenCRL >= v.seenCRL { // else v holds a newer list, whose date is the floor
		v.seen, v.seenCRL = m.Seen, m.SeenCRL
	}
	v.floorCRL = max(v.floorCRL, m.CRL)
	v.shown(m.Numbers)
	v.mu.Unlock()
	r.mu.Lock()
	r.floorRoot, r.floorAt = m.Root, maxTime(r.floorAt, m.Status)
	r.mu.Unlock()
	return nil
}

// loadNewest raises v's newest numbers of the root's lists (Newest) to
// dir's MarksFile's: what another process of the machine was shown since.
// raised: one is higher now, so sessions are to be checked again.
func loadNewest(dir string, v *Verifier) (raised bool, err error) {
	m, b, err := readMarks(dir)
	if err != nil || b == nil || m.Root != Fingerprint(v.Root()) {
		return false, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	was := v.newest
	v.shown(m.Numbers)
	return v.newest != was, nil
}

// KeepMarks writes v's and r's newest (r nil: v's alone) into dir's
// MarksFile, never below what another process of the machine wrote there
// (RulesFloor.tla Restart, mutant floor-in-memory).
func KeepMarks(dir string, v *Verifier, r *Rules) error {
	m := marks{Root: Fingerprint(v.Root())}
	v.mu.Lock()
	m.CRL, m.Seen, m.SeenCRL, m.Numbers = v.floorCRL, v.seen, v.seenCRL, v.newest
	for _, s := range v.crls {
		m.CRL = max(m.CRL, s.number.Int64())
	}
	v.mu.Unlock()
	if r != nil {
		r.mu.Lock()
		if r.floorRoot == m.Root {
			m.Status = r.floorAt
		}
		if h := r.held; h != nil && Fingerprint(h.root) == m.Root {
			m.Status = maxTime(m.Status, h.at)
		}
		r.mu.Unlock()
	}
	// The file's own and m, or nil when the file says it all: a fresh
	// process's Load writes nothing (TestLoadOfUnchangedMarksWritesNothing).
	next := func() ([]byte, error) {
		old, had, err := readMarks(dir)
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(m.with(old))
		if err != nil || bytes.Equal(had, b) {
			return nil, err
		}
		return b, nil
	}
	if b, err := next(); err != nil || b == nil {
		return err
	}
	unlock, err := orgaudit.LockFile(filepath.Join(dir, marksLock))
	if err != nil {
		return err
	}
	defer unlock()
	b, err := next()
	if err != nil || b == nil {
		return err
	}
	return writeFile(filepath.Join(dir, MarksFile), b)
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
