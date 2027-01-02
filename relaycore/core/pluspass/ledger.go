// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pluspass

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgaudit"
)

// FileLedger is a Ledger kept in memory and appended to a file (when it
// has one), fsynced before a grant is applied and answered: a restart
// forgets no grant. A purchase's order id and counts are deleted, from
// memory and the file, once the issuer's clock reaches Retention after
// the purchase's end (Prune; also at open, Take and End). The end is the
// store's time, never the issuer's clock, and only the latest the store
// gave counts (a refund's may be earlier). A clock stepped back deletes
// nothing early (it only delays) and resurrects nothing: the deleted
// lines are gone from the file, and the watermark (the latest deadline
// deleted, kept in the file) refuses a purchase whose deadline is at or
// before it, so its count never restarts from zero. A clock stepped
// forward is trusted (NTP keeps it).
type FileLedger struct {
	mu   sync.Mutex
	file *logFile                      // nil: in memory only
	n    map[string]map[string]int     // purchase -> budget key -> passes issued
	got  map[string]map[[32]byte]grant // purchase -> batch -> its grant
	end  map[string]time.Time          // purchase -> its end
	// replaced are the purchases another took the place of: a request that
	// asked the store before the switch takes nothing after it.
	replaced map[string]bool
	wm       time.Time
	Now      func() time.Time // time.Now when nil
}

// grant is what a batch was granted: n passes under the budget key sub.
type grant struct {
	sub string
	n   int
}

// OpenLedger reads path's grants and appends new ones; "" keeps them in
// memory only. Its lines: "<count> <budget key> <batch> <purchase>" (a grant),
// "e <time> <purchase>" (the purchase's end), "w <time>" (the watermark).
// A last line a crash cut short is cut off (its grant was never
// answered); any other line that is none of these refuses the start, as
// it may hide a grant.
func OpenLedger(path string) (*FileLedger, error) { return openLedger(orgaudit.OS, path, "", nil) }

// OpenLedgerMarked is OpenLedger with a mark kept at mark, in a directory
// the ledger is never copied back with: an older ledger is ErrOlder.
func OpenLedgerMarked(path, mark string, now func() time.Time) (*FileLedger, error) {
	return openLedger(orgaudit.OS, path, mark, now)
}

// AdoptLedger makes the mark of path, a copy of a lost machine's ledger,
// so OpenLedgerMarked takes it (spec/PlusLedger.tla Restore). Only with new
// signing keys and an empty spent set: what was issued and spent after the
// copy was made is not in it. now is the issuer's clock (time.Now when nil):
// what ended by it leaves the ledger here as at a start.
func AdoptLedger(path, mark string, now func() time.Time) error {
	l, err := OpenLedgerMarked(path, "", now)
	if err != nil {
		return err
	}
	b, err := readAll(l.file.fs, path)
	if err != nil {
		return err
	}
	l.file.reset(b)
	return rewrite(l.file.fs, mark, ".mark-", l.file.line('m'))
}

func openLedger(fsys orgaudit.FS, path, mark string, now func() time.Time) (*FileLedger, error) {
	l := &FileLedger{n: map[string]map[string]int{}, got: map[string]map[[32]byte]grant{}, end: map[string]time.Time{}, replaced: map[string]bool{}, Now: now}
	if path == "" {
		return l, nil
	}
	file, b, err := openMarked(fsys, path, mark)
	if err != nil {
		return nil, fmt.Errorf("pluspass: the issuer's ledger %s: %w", path, err)
	}
	for i, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		if line == "" {
			continue
		}
		f := strings.SplitN(line, " ", 4)
		var t time.Time
		var c int
		var d []byte
		switch {
		case len(f) == 2 && f[0] == "w":
			if t, err = time.Parse(time.RFC3339Nano, f[1]); err == nil && t.After(l.wm) {
				l.wm = t
			}
		case len(f) == 3 && f[0] == "e":
			if t, err = time.Parse(time.RFC3339Nano, f[1]); err == nil {
				l.end[f[2]] = t
			}
		case len(f) == 4:
			c, err = strconv.Atoi(f[0])
			if d, _ = hex.DecodeString(f[2]); err == nil && c > 0 && len(d) == 32 && l.end[f[3]] != (time.Time{}) {
				l.take(f[3], [32]byte(d), grant{f[1], c})
			} else {
				err = fmt.Errorf("a grant with no batch, or no end before it")
			}
		default:
			err = fmt.Errorf("unknown")
		}
		if err != nil {
			return nil, fmt.Errorf("pluspass: the issuer's ledger %s: line %d is not a grant, an end or a watermark, so it may hide a grant and the issuer issues no pass: restore the file from a backup (never empty it: every purchase would get its passes again)", path, i+1)
		}
	}
	l.file = file
	if err := l.Prune(); err != nil {
		return nil, err
	}
	return l, nil
}

// take applies a batch's grant, once.
func (l *FileLedger) take(purchase string, batch [32]byte, g grant) {
	if _, ok := l.got[purchase][batch]; ok {
		return // written again after a write that was not answered
	}
	if l.n[purchase] == nil {
		l.n[purchase], l.got[purchase] = map[string]int{}, map[[32]byte]grant{}
	}
	l.n[purchase][g.sub] += g.n
	l.got[purchase][batch] = g
}

func grantLine(purchase string, batch [32]byte, g grant) string {
	return fmt.Sprintf("%d %s %x %s\n", g.n, g.sub, batch, purchase)
}

// Granted is how many passes batch was granted before (0: none).
func (l *FileLedger) Granted(purchase string, batch [32]byte) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.got[purchase][batch].n
}

// Given is how many passes purchase and the ones it replaced (older) were
// given under sub.
func (l *FileLedger) Given(purchase string, older []string, sub string) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.replaced[purchase] {
		return 0, ErrNotActive
	}
	return l.given(purchase, older, sub), nil
}

func (l *FileLedger) given(purchase string, older []string, sub string) int {
	n := l.n[purchase][sub]
	for _, o := range older {
		n += l.n[o][sub]
	}
	return n
}

func (l *FileLedger) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func endLine(purchase string, t time.Time) string {
	return "e " + t.UTC().Format(time.RFC3339Nano) + " " + purchase + "\n"
}

// Take grants min(n, max - issued) under the purchase's budget key sub,
// recording the purchase's end (the latest the store gave) and the grant
// first. A batch granted before is its grant again: a client whose answer
// was lost asks again, and it counts once (spec/PlusLedger.tla Issue).
// What the purchases it replaced (older) were issued under sub counts too.
func (l *FileLedger) Take(purchase string, older []string, sub string, batch [32]byte, n, max int, end time.Time) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.prune(); err != nil {
		return 0, err
	}
	if !end.Add(Retention).After(l.wm) { // deleted already: its count never restarts
		return 0, ErrNotActive
	}
	if g, ok := l.got[purchase][batch]; ok {
		return g.n, nil
	}
	if l.replaced[purchase] {
		return 0, ErrNotActive
	}
	used := l.given(purchase, older, sub)
	for _, o := range older {
		l.replaced[o] = true
	}
	var b strings.Builder
	if end.After(l.end[purchase]) {
		b.WriteString(endLine(purchase, end))
	} else {
		end = l.end[purchase]
	}
	g := min(n, max-used)
	if g > 0 {
		b.WriteString(grantLine(purchase, batch, grant{sub, g}))
	}
	if b.Len() == 0 {
		return 0, nil
	}
	if err := l.append(b.String()); err != nil {
		return 0, err
	}
	l.end[purchase] = end
	if g <= 0 {
		return 0, nil
	}
	l.take(purchase, batch, grant{sub, g})
	return g, nil
}

// End records that a purchase the ledger holds ended at end (a refund
// may make it earlier than the paid period's end).
func (l *FileLedger) End(purchase string, end time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if old, ok := l.end[purchase]; ok && !old.Equal(end) {
		if err := l.append(endLine(purchase, end)); err != nil {
			return err
		}
		l.end[purchase] = end
	}
	return l.prune()
}

func (l *FileLedger) append(lines string) error {
	if err := l.file.append(lines); err != nil {
		return fmt.Errorf("pluspass: the issuer's ledger: %w", err)
	}
	return nil
}

// Prune deletes every purchase whose end is Retention or more before the
// issuer's clock: the file is rewritten without it (beside it, fsynced,
// renamed over it), then memory. The issuer's service calls it daily.
func (l *FileLedger) Prune() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.prune()
}

func (l *FileLedger) prune() error {
	now, wm := l.now(), l.wm
	var gone []string
	for p, e := range l.end {
		if d := e.Add(Retention); !now.Before(d) {
			gone = append(gone, p)
			if d.After(wm) {
				wm = d
			}
		}
	}
	if len(gone) == 0 {
		return nil
	}
	if l.file != nil {
		var b strings.Builder
		b.WriteString(wmLine(wm))
		for p, e := range l.end {
			if !now.Before(e.Add(Retention)) {
				continue
			}
			b.WriteString(endLine(p, e))
			for batch, g := range l.got[p] {
				b.WriteString(grantLine(p, batch, g))
			}
		}
		if err := l.file.replace(".ledger-", b.String()); err != nil {
			return fmt.Errorf("pluspass: the issuer's ledger: %w", err)
		}
	}
	for _, p := range gone {
		delete(l.end, p)
		delete(l.n, p)
		delete(l.got, p)
		delete(l.replaced, p)
	}
	l.wm = wm
	return nil
}

// Close is nil: each append opens and closes the file.
func (l *FileLedger) Close() error { return nil }
