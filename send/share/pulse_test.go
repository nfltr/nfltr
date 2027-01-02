// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package share

import (
	"errors"
	"net"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// told is what a Pulse told, in order.
type told struct {
	mu  sync.Mutex
	got []Stall
}

func (l *told) on(s Stall) {
	l.mu.Lock()
	l.got = append(l.got, s)
	l.mu.Unlock()
}

func (l *told) is(want ...Stall) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Equal(l.got, want)
}

func (l *told) all() []Stall {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.got)
}

// TestPulseTellsStalledAndResumed: a running Pulse tells stalled exactly
// StallAfter after the last progress, not a moment before; progress
// before that keeps it quiet; the next progress tells resumed, once; a
// second silence is a second stall. Before Start and after Stop nothing
// is told, and State keeps the last word.
func TestPulseTellsStalledAndResumed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var got told
		p := NewPulse(got.on)
		const true, false = NetworkStalled, Moving // no relay to hear: every stall is this network's
		said := func(when string, want ...Stall) {
			t.Helper()
			synctest.Wait()
			if !got.is(want...) {
				t.Fatalf("%s: told %v, want %v", when, got.all(), want)
			}
		}
		time.Sleep(2 * StallAfter)
		said("before Start")
		p.Start()
		time.Sleep(StallAfter - time.Millisecond)
		said("a millisecond before the bound")
		p.Note() // progress: the bound runs from here
		time.Sleep(StallAfter - time.Millisecond)
		said("a millisecond before the bound from the last progress")
		time.Sleep(time.Millisecond)
		said("at the bound", true)
		if p.State() != NetworkStalled {
			t.Fatal("State is not the stall that was told")
		}
		time.Sleep(10 * StallAfter)
		said("a long stall is told once", true)
		p.Note()
		p.Note()
		said("progress again", true, false)
		if p.State() != Moving {
			t.Fatal("State is a stall after resumed was told")
		}
		time.Sleep(StallAfter)
		said("a second silence", true, false, true)
		p.Stop()
		p.Note()
		time.Sleep(2 * StallAfter)
		said("after Stop", true, false, true)
	})
}

// TestWatchPulseNotesASessionsProgress: bytes read and bytes handed on
// through WatchPulse are the Pulse's progress, on any of its sessions; a
// session that only waits is none.
func TestWatchPulseNotesASessionsProgress(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var got told
		p := NewPulse(got.on)
		a1, b1 := net.Pipe()
		a2, b2 := net.Pipe()
		w1, w2 := WatchPulse(a1, p), WatchPulse(a2, p)
		defer w1.Close() //nolint:errcheck
		defer w2.Close() //nolint:errcheck
		defer b1.Close() //nolint:errcheck
		defer b2.Close() //nolint:errcheck
		p.Start()
		defer p.Stop()
		go func() { // the first session waits; the second moves a byte every 10 s, read then written in turn
			buf := make([]byte, 1)
			for i := range 4 {
				time.Sleep(10 * time.Second)
				if i%2 == 0 {
					_, _ = b2.Write([]byte{1})
				} else {
					_, _ = b2.Read(buf)
				}
			}
		}()
		go func() { _, _ = w1.Read(make([]byte, 1)) }()
		buf := make([]byte, 1)
		for i := range 4 {
			var err error
			if i%2 == 0 {
				_, err = w2.Read(buf)
			} else {
				_, err = w2.Write(buf)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		if !got.is() {
			t.Fatalf("40 s with a byte every 10 s on one session told %v, want nothing", got.all())
		}
		time.Sleep(StallAfter)
		synctest.Wait()
		if !got.is(NetworkStalled) {
			t.Fatalf("%v after the last byte told %v, want stalled", StallAfter, got.all())
		}
		go func() { _, _ = b2.Write([]byte{1}) }()
		if _, err := w2.Read(buf); err != nil {
			t.Fatal(err)
		}
		if !got.is(NetworkStalled, Moving) {
			t.Fatalf("a byte after the stall told %v, want stalled then resumed", got.all())
		}
	})
}

// heldWrite is a session whose Write takes some of its bytes into a
// local window and waits there for the peer's acknowledgement; when the
// session is reset (fail) it returns what it took, with the reset.
type heldWrite struct {
	net.Conn
	fail chan struct{}
}

var errReset = errors.New("session reset")

func (c heldWrite) Write(b []byte) (int, error) {
	<-c.fail
	return len(b) - 1, errReset
}

// TestFailedWriteIsNoProgress: a write that waited on a session whose
// network died and then failed (the session was reset) returns the bytes
// its window took before it waited. Nobody acknowledged them: the stall
// told meanwhile stands (no Moving), through WatchPulse and NotePulse
// alike, and the writer still gets the count and the error.
func TestFailedWriteIsNoProgress(t *testing.T) {
	t.Parallel()
	for name, wrap := range map[string]func(net.Conn, *Pulse) net.Conn{"WatchPulse": WatchPulse, "NotePulse": NotePulse} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var got told
				p := NewPulse(got.on)
				a, b := net.Pipe()
				defer b.Close() //nolint:errcheck
				fail := make(chan struct{})
				w := wrap(heldWrite{a, fail}, p)
				defer w.Close() //nolint:errcheck
				p.Start()
				defer p.Stop()
				type res struct {
					n   int
					err error
				}
				wrote := make(chan res, 1)
				go func() {
					n, err := w.Write(make([]byte, 100))
					wrote <- res{n, err}
				}()
				time.Sleep(StallAfter)
				synctest.Wait()
				if !got.is(NetworkStalled) {
					t.Fatalf("%v with a write waiting told %v, want stalled", StallAfter, got.all())
				}
				close(fail)
				r := <-wrote
				synctest.Wait()
				if r.n != 99 || !errors.Is(r.err, errReset) {
					t.Fatalf("the failed write returned %d, %v; want what the session took (99) and its reset", r.n, r.err)
				}
				if !got.is(NetworkStalled) {
					t.Fatalf("a write that failed after the stall told %v: want the stall to stand, bytes nobody acknowledged are no progress", got.all())
				}
				if p.State() != NetworkStalled {
					t.Fatalf("State after the failed write is %v, want the stall", p.State())
				}
			})
		})
	}
}

// TestPulseTellsWhoseStall: with a relay to hear (Relay), a stall is the
// other device's while the relay is heard, this device's once it was not
// heard for RelayHeard.
//   - The relay heard after the last progress: PeerStalled at StallAfter,
//     and for as long as its words keep coming.
//   - Its words stop: NetworkStalled when the last is RelayHeard old.
//   - It is heard again: PeerStalled only StallAfter later (the sessions
//     get that long to move first); progress tells Moving.
//   - The relay last heard before the last progress and never after:
//     nothing at StallAfter (a word from before says nothing of the
//     network since), NetworkStalled when that word is RelayHeard old,
//     never PeerStalled.
func TestPulseTellsWhoseStall(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var got told
		var mu sync.Mutex
		relay := time.Now()
		hear := func() {
			mu.Lock()
			relay = time.Now()
			mu.Unlock()
		}
		p := NewPulse(got.on)
		p.Relay(func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return relay
		})
		said := func(when string, want ...Stall) {
			t.Helper()
			synctest.Wait()
			if !got.is(want...) {
				t.Fatalf("%s: told %v, want %v", when, got.all(), want)
			}
		}
		p.Start()
		defer p.Stop()
		time.Sleep(10 * time.Second)
		hear() // 10 s after the last progress
		time.Sleep(StallAfter - 10*time.Second - time.Millisecond)
		said("a millisecond before the bound")
		time.Sleep(time.Millisecond)
		said("at the bound, the relay heard since the last progress", PeerStalled)
		if p.State() != PeerStalled {
			t.Fatal("State is not the stall that was told")
		}
		for range 4 { // its ping, every 15 s
			time.Sleep(10 * time.Second)
			hear()
			time.Sleep(5 * time.Second)
		}
		said("the relay heard throughout", PeerStalled)
		time.Sleep(RelayHeard - 5*time.Second - time.Millisecond) // the last word came 5 s ago
		said("a millisecond before the relay's last word is RelayHeard old", PeerStalled)
		time.Sleep(time.Millisecond)
		said("the relay not heard for RelayHeard", PeerStalled, NetworkStalled)
		time.Sleep(time.Minute)
		said("a long silence is told once", PeerStalled, NetworkStalled)
		hear()
		time.Sleep(StallAfter - time.Second)
		hear()
		said("the relay back for less than the bound", PeerStalled, NetworkStalled)
		time.Sleep(2 * time.Second)
		said("the relay back for the bound, nothing moved", PeerStalled, NetworkStalled, PeerStalled)
		p.Note()
		said("progress", PeerStalled, NetworkStalled, PeerStalled, Moving)

		// the relay's last word is from before the last progress
		time.Sleep(12 * time.Second)
		hear()
		time.Sleep(time.Second)
		p.Note()
		time.Sleep(StallAfter + time.Second)
		said("the bound passed, the relay last heard before the last progress", PeerStalled, NetworkStalled, PeerStalled, Moving)
		time.Sleep(RelayHeard - StallAfter - 2*time.Second - time.Millisecond)
		said("a millisecond before that word is RelayHeard old", PeerStalled, NetworkStalled, PeerStalled, Moving)
		time.Sleep(time.Millisecond)
		said("that word RelayHeard old", PeerStalled, NetworkStalled, PeerStalled, Moving, NetworkStalled)
	})
}
