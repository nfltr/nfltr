// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgaudit"
)

// Month is a relay's count of the bytes it relays a month
// (spec/RelayBudget.tla): those it counts against shares' caps (relayed
// frames only), every share together, in the clock's UTC calendar month.
// At or over Budget (nf1.anon.month_relay_bytes; 0: none) a new share is
// refused with ErrNotHere (notice 19) before anything is opened or spent.
// At or over Free (nf1.anon.month_free_relay_bytes; 0: none) a new share
// without a Plus pass opens for signalling only, until the month turns
// (ErrPausedMonth). Shares already flowing finish. The count is kept in a file: before it
// passes what the file holds, a line "<month> <bytes>" (the count plus a
// chunk) is appended and fsynced, then applied: ahead, once less than half
// a chunk is left, by the caller that got there, with no lock held, so
// others wait only when they pass what the file holds. A restart reads the last
// line back, so it counts up to a chunk more than the relay forwarded,
// never less. Safe for concurrent use.
type Month struct {
	Budget, Free int64

	mu    sync.Mutex
	fs    orgaudit.FS
	path  string
	chunk int64
	month string // "2006-01", UTC
	used  int64  // bytes counted in month
	held  int64  // the count the file holds for month
	// writing: a caller writes the file, one at a time (reserve); wrote is
	// told when it is done.
	writing bool
	wrote   *sync.Cond
}

// monthChunk is the least a reservation adds: one fsync per 64 MiB
// relayed (a 1024th of the budget when that is more).
const monthChunk = 64 << 20

// monthFull is the open refused at the month's budget.
type monthFull struct{ budget int64 }

func (e monthFull) Error() string {
	return fmt.Sprintf("this relay relayed its %s for this month; nothing was opened or spent: share again (the app opens on the next listed relay)", Size(e.budget))
}
func (monthFull) Is(target error) bool { return target == ErrNotHere }

// OpenMonth is a month with those two limits (0: none, not both), counted in the file at
// path (made if missing; its torn last line cut) as of now. A line that
// does not parse refuses the start: it may hide the month's bytes.
func OpenMonth(path string, budget, free int64, now time.Time) (*Month, error) {
	return openMonth(orgaudit.OS, path, budget, free, now)
}

func openMonth(fsys orgaudit.FS, path string, budget, free int64, now time.Time) (*Month, error) {
	if budget < 0 || free < 0 || budget+free == 0 || path == "" {
		return nil, errors.New("anonshare: a month's limit needs bytes > 0 and a file")
	}
	if err := orgaudit.AppendLines(fsys, path, nil); err != nil {
		return nil, fmt.Errorf("the month's relayed bytes file: %w", err)
	}
	b, err := readFile(fsys, path)
	if err != nil {
		return nil, fmt.Errorf("the month's relayed bytes file: %w", err)
	}
	m := &Month{Budget: budget, Free: free, fs: fsys, path: path, chunk: max(monthChunk, budget/1024), month: monthOf(now)}
	m.wrote = sync.NewCond(&m.mu)
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	for i, l := range lines {
		if l == "" && len(lines) == 1 {
			break
		}
		mo, n, ok := strings.Cut(l, " ")
		v, err := strconv.ParseInt(n, 10, 64)
		if _, terr := time.Parse("2006-01", mo); !ok || err != nil || v < 0 || terr != nil {
			return nil, fmt.Errorf("the month's relayed bytes file %s: line %d is not \"<month> <bytes>\", so it may hide this month's bytes and the relay does not start: restore the file from a backup (deleting it counts this month from 0: the bytes relayed so far this month are then not counted)", path, i+1)
		}
		// The newest month's largest count: two relays write the file while one
		// takes over from the other. A clock behind the file keeps its month
		// (RelayBudget.tla Restart).
		if mo > m.month || mo == m.month && v > m.held {
			m.month, m.used, m.held = mo, v, v
		}
	}
	return m, nil
}

func readFile(fsys orgaudit.FS, path string) ([]byte, error) {
	f, err := fsys.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.NewSectionReader(f, 0, fi.Size()))
}

func monthOf(t time.Time) string { return t.UTC().Format("2006-01") }

// roll starts a count of 0 in a later month (RelayBudget.tla Roll); a
// clock stepped back keeps the month it counted.
func (m *Month) roll(now time.Time) {
	if mo := monthOf(now); mo > m.month {
		m.month, m.used, m.held = mo, 0, 0
	}
}

// admit refuses a new share at or over the budget (RelayBudget.tla Open).
func (m *Month) admit(now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.roll(now)
	if m.Budget > 0 && m.used >= m.Budget {
		return monthFull{m.Budget}
	}
	return nil
}

// FreeOver is whether the month's bytes are at or over Free: a new share
// without a Plus pass is not relayed (RelayBudget.tla Open).
func (m *Month) FreeOver(now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.roll(now)
	return m.Free > 0 && m.used >= m.Free
}

// count adds n relayed bytes, reserving in the file first when they pass
// what it holds (Forward, Reserve); a failed reservation counts nothing.
// It may wait for the disk: the caller holds no lock others need.
func (m *Month) count(now time.Time, n int64) error {
	_, err := m.take(now, n)
	return err
}

// take is count, and the month it counted n in (giveBack).
func (m *Month) take(now time.Time, n int64) (month string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.roll(now)
	for m.used+n > m.held {
		if m.writing {
			m.wrote.Wait()
		} else if err := m.reserve(n); err != nil {
			return "", err
		}
	}
	m.used += n
	month = m.month
	if m.held-m.used < m.chunk/2 && !m.writing {
		_ = m.reserve(0) // ahead: the file covers n; the caller that passes it hears of a failure
	}
	return month, nil
}

// giveBack takes n bytes counted in month, and then not relayed, out of
// its count.
func (m *Month) giveBack(month string, n int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if month == m.month {
		m.used -= n
	}
}

// reserve appends and fsyncs the count, n and a chunk, then applies it
// (RelayBudget.tla Reserve, Reserved; an error: ReserveFail). m.mu is held
// but for the write, and no other write runs.
func (m *Month) reserve(n int64) error {
	month, held := m.month, m.used+n+m.chunk
	m.writing = true
	m.mu.Unlock()
	err := orgaudit.AppendLines(m.fs, m.path, []byte(month+" "+strconv.FormatInt(held, 10)+"\n"))
	m.mu.Lock()
	m.writing = false
	m.wrote.Broadcast()
	if err != nil {
		return fmt.Errorf("the relay could not record this month's relayed bytes (%w), so it closed the share: share again (the app opens on the next listed relay); the relay's operator: free the disk of %s", err, m.path)
	}
	if month == m.month { // else the month turned meanwhile: the line is the old one's
		m.held = held
	}
	return nil
}

// Used is the bytes counted in the month of now.
func (m *Month) Used(now time.Time) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.roll(now)
	return m.used
}
