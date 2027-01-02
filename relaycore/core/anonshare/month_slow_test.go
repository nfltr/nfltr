// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgaudit"
	"github.com/nfltr/nfltr/relay/client/orgaudit/crashfs"
)

// slowFS is a disk whose fsync, once slow, takes a minute.
type slowFS struct {
	*crashfs.FS
	slow  atomic.Bool
	gate  chan struct{} // closed: a slow fsync ends at once
	syncs atomic.Int32
}

func (x *slowFS) OpenFile(name string, flag int, perm os.FileMode) (orgaudit.File, error) {
	f, err := x.FS.OpenFile(name, flag, perm)
	return slowFile{f, x}, err
}

type slowFile struct {
	orgaudit.File
	x *slowFS
}

func (f slowFile) Sync() error {
	if f.x.slow.Load() {
		f.x.syncs.Add(1)
		minute, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		select {
		case <-minute.Done():
		case <-f.x.gate:
		}
	}
	return f.File.Sync()
}

// While the month's file is written, no lock of all shares is held: another
// share opens, pairs and moves bytes the file already covers. Only what goes
// past the file waits for it.
func TestMonthSlowDiskHoldsNoOtherShare(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		x := &slowFS{FS: &crashfs.FS{}}
		r := NewRendezvous(DefaultLimits, clk.now)
		m, err := openMonth(x, "month", 1<<40, 0, clk.now())
		if err != nil {
			t.Fatal(err)
		}
		r.Month = m
		s, rv := paired(t, r)
		x.slow.Store(true)
		m.used = m.held - 2000 // little is left of what the file holds
		began := time.Now()
		sent := make(chan error, 1)
		go func() { sent <- s.Send(t.Context(), Frame{FrameWord, make([]byte, 500)}) }()
		synctest.Wait()
		if n := x.syncs.Load(); n != 1 {
			t.Fatalf("%d writes under way, want 1: ahead of what the file holds", n)
		}
		s2, rv2 := paired(t, r)
		if err := s2.Send(t.Context(), Frame{FrameWord, make([]byte, 100)}); err != nil {
			t.Fatal(err)
		}
		if _, err := rv2.Recv(t.Context()); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(began); d != 0 {
			t.Fatalf("another share waited %v for the disk", d)
		}
		// Past what the file holds: only once it holds more.
		past := make(chan error, 1)
		go func() { past <- s2.Send(t.Context(), Frame{FrameWord, make([]byte, 5000)}) }()
		synctest.Wait()
		if !r.mu.TryLock() {
			t.Fatal("the lock of all shares is held while the month's file is written")
		}
		r.mu.Unlock()
		if err := <-past; err != nil {
			t.Fatal(err)
		}
		if d := time.Since(began); d != time.Minute {
			t.Fatalf("bytes past the file went after %v, want them to wait for the write", d)
		}
		if err := <-sent; err != nil {
			t.Fatal(err)
		}
		if _, err := rv.Recv(t.Context()); err != nil {
			t.Fatal(err)
		}
		if m.used > m.held {
			t.Fatalf("counted %d, the file holds %d", m.used, m.held)
		}
	})
}

// The first bytes of all wait for the file with no lock of all shares held.
func TestMonthFirstWriteHoldsNoLock(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		x := &slowFS{FS: &crashfs.FS{}, gate: make(chan struct{})}
		r := NewRendezvous(DefaultLimits, clk.now)
		m, err := openMonth(x, "month", 1<<40, 0, clk.now())
		if err != nil {
			t.Fatal(err)
		}
		r.Month = m
		s, _ := paired(t, r)
		m.used = m.held
		x.slow.Store(true)
		sent := make(chan error, 1)
		go func() { sent <- s.Send(t.Context(), Frame{FrameWord, make([]byte, 500)}) }()
		synctest.Wait()
		free := r.mu.TryLock()
		if free {
			r.mu.Unlock()
		} else {
			close(x.gate) // the bubble's clock stands while a lock is held across a wait
		}
		if err := <-sent; err != nil {
			t.Fatal(err)
		}
		if !free {
			t.Fatal("the lock of all shares is held while the month's file is written")
		}
	})
}

// A frame the relay refuses is not in the month's count.
func TestMonthRefusedFrameNotCounted(t *testing.T) {
	t.Parallel()
	clk := newClock()
	r := NewRendezvous(DefaultLimits, clk.now)
	r.Month = monthOn(t, &crashfs.FS{}, 1<<40, clk.now())
	s, _ := paired(t, r)
	if err := s.Send(t.Context(), Frame{FramePAKE, make([]byte, 33)}); err == nil {
		t.Fatal("a second PAKE was taken")
	}
	if err := s.Send(t.Context(), Frame{FrameWord, make([]byte, 33)}); err == nil {
		t.Fatal("an ended share took a frame")
	}
	if got := r.Month.Used(clk.now()); got != hs {
		t.Fatalf("used %d, want the handshake's %d", got, hs)
	}
}

// The month turns while its file is written: the new month's bytes are not
// covered by the old month's line.
func TestMonthTurnsDuringTheWrite(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dec := time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)
		jan := dec.Add(time.Hour)
		x := &slowFS{FS: &crashfs.FS{}}
		m, err := openMonth(x, "month", 1<<40, 0, dec)
		if err != nil {
			t.Fatal(err)
		}
		x.slow.Store(true)
		done := make(chan error, 1)
		go func() { done <- m.count(dec, 10) }()
		synctest.Wait()
		m.Used(jan) // the month turns
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if err := m.count(jan, 7); err != nil {
			t.Fatal(err)
		}
		again, err := openMonth(x, "month", 1<<40, 0, jan) // the relay restarted
		if err != nil {
			t.Fatal(err)
		}
		if got := again.Used(jan); got < m.Used(jan) || m.Used(jan) < 7 {
			t.Fatalf("a restart reads %d, the month counted %d", got, m.Used(jan))
		}
	})
}
