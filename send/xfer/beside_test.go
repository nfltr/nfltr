// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// besideRun receives 64 chunks and a small file over 2 sessions, the nth
// session of it slowed by lag(n) a write, with Receiving.Beside, and checks
// that every byte was written once and the source's. It returns how long it
// took and when each session after the first was opened.
func besideRun(t *testing.T, beside func() bool, lag func(n int) time.Duration, fail func(n int) error) (took time.Duration, opened []time.Duration, x *striped) {
	t.Helper()
	return besideOf(t, tree(t, 64*maxData), 64*maxData+5, beside, lag, fail)
}

// besideOf is besideRun of src, size bytes.
func besideOf(t *testing.T, src string, size int64, beside func() bool, lag func(n int) time.Duration, fail func(n int) error) (took time.Duration, opened []time.Duration, x *striped) {
	t.Helper()
	s, err := NewSource([]string{src})
	must(t, err)
	dst := t.TempDir()
	x = &striped{t: t, s: s, wrap: func(n int, c net.Conn) io.ReadWriter { return trickle{c, lag(n)} }}
	var written int64
	var mu sync.Mutex // opened's
	began := time.Now()
	first, _ := x.open(t.Context())
	a, err := ReceiveFrom(t.Context(), first, Receiving{Dir: dst, K: 2, Beside: beside, Progress: func(n int64) { written = n },
		Open: func(ctx context.Context) (Session, error) {
			mu.Lock()
			opened = append(opened, time.Since(began))
			n := len(opened)
			mu.Unlock()
			if err := fail(n); err != nil {
				return nil, err
			}
			return x.open(ctx)
		}})
	took = time.Since(began)
	x.wg.Wait()
	if err != nil || !a.OK || x.oks != 1 {
		t.Fatalf("receive %+v, %v; %d senders read the commit's answer, want 1", a, err, x.oks)
	}
	if written != size {
		t.Errorf("%d bytes written, want each once: %d", written, size)
	}
	if digest(t, src) != digest(t, dst+"/data") {
		t.Error("differs from the source")
	}
	return took, opened, x
}

// trickle is a line that takes lag for a chunk, its bytes coming all along.
type trickle struct {
	net.Conn
	lag time.Duration
}

func (c trickle) Write(p []byte) (n int, err error) {
	for part := range slices.Chunk(p, maxData/10) {
		m, err := slow{c.Conn, c.lag * time.Duration(len(part)) / maxData}.Write(part)
		if n += m; err != nil {
			return n, err
		}
	}
	return n, nil
}

func always() bool         { return true }
func neverFails(int) error { return nil }

// A receive whose sessions crawl tries one more beside them and goes on over
// new ones, as the first is clearly faster (spec Stripe.tla Split, Close).
func TestBesideLeavesSlowSessions(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		lag := func(n int) time.Duration {
			if n <= 2 {
				return 2 * time.Second
			}
			return 5 * time.Millisecond
		}
		alone, _, _ := besideRun(t, nil, lag, neverFails)
		took, opened, x := besideRun(t, always, lag, neverFails)
		if took > alone/2 || took > slowFor+besideFor+10*time.Second {
			t.Errorf("took %v, %v without a session beside", took, alone)
		}
		if len(opened) < 2 || opened[1] < slowFor || len(opened) > 6 {
			t.Errorf("sessions opened at %v, want the second after %v of the crawl, and 6 at most", opened, slowFor)
		}
		if extra := x.total() - 64*maxData; extra > 4*4*maxData {
			t.Errorf("%d bytes sent again", extra)
		}
	})
}

// triesOf is when a receive that got came(t) bytes by t tries, each try
// finding nothing faster.
func triesOf(d time.Duration, came func(time.Duration) int64) (tries []time.Duration) {
	var b besides
	t0 := time.Now()
	for t := time.Duration(0); t < d; t += besideLook {
		if b.try(t0.Add(t), came(t)) {
			tries = append(tries, t)
			b.failed(t0.Add(t), came(t))
		}
	}
	return tries
}

// On a line that is slow for every session the tries are few, and each
// waits longer than the one before; the sessions that were there stay.
func TestBesideEndsOnASlowLine(t *testing.T) {
	t.Parallel()
	crawl := func(t time.Duration) int64 { return int64(t.Seconds() * 1e4) }
	tries := triesOf(time.Hour, crawl)
	if len(tries) != besideMost || tries[0] > slowFor+besideLook {
		t.Fatalf("tries at %v, want %d, the first after %v", tries, besideMost, slowFor)
	}
	for i, at := range tries[1:] {
		if at-tries[i] < besidePause<<i {
			t.Errorf("tries at %v: pause %d is under %v", tries, i, besidePause<<i)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		lag := func(int) time.Duration { return 20 * time.Second }
		took, _, x := besideRun(t, always, lag, neverFails)
		if alone, _, _ := besideRun(t, nil, lag, neverFails); took > alone*11/10 {
			t.Errorf("took %v, %v without a session beside", took, alone)
		}
		if extra := x.total() - 64*maxData; extra > 2*besideMost*4*maxData {
			t.Errorf("%d bytes sent again", extra)
		}
	})
}

// While nothing comes there is no try (the path is cut, or its relay gone),
// and after a long silence the slow stretch starts anew.
func TestBesideWaitsOutASilence(t *testing.T) {
	t.Parallel()
	const cut, back = 8 * time.Second, 60 * time.Second
	tries := triesOf(2*time.Minute, func(t time.Duration) int64 {
		if t > cut {
			t = max(cut, cut+t-back)
		}
		return int64(t.Seconds() * 1e4)
	})
	if len(tries) == 0 || tries[0] < back+slowFor {
		t.Errorf("tries at %v, want the first %v after %v", tries, slowFor, back)
	}
}

// Nor does the time count in which Beside said no.
func TestBesideCountsFromItsYes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const yes = 20 * time.Second
		began := time.Now()
		lag := func(int) time.Duration { return 2 * time.Second }
		_, with, _ := besideRun(t, func() bool { return time.Since(began) >= yes }, lag, neverFails)
		_, without, _ := besideRun(t, nil, lag, neverFails)
		i := 0
		for i < len(without) && i < len(with) && (with[i]-without[i]).Abs() < time.Second/2 {
			i++
		}
		if i == len(with) || with[i] < yes+slowFor-besideLook {
			t.Errorf("sessions opened at %v, without Beside at %v: want a try %v after %v", with, without, slowFor, yes)
		}
	})
}

// A session that gave chunks away still gets the starts of their files from
// its sender, as files it asked for whole: what the other session wrote of
// them stays. As fast as the other, it stays and gets there.
func TestBesideKeepsWhatTheOtherWrote(t *testing.T) {
	t.Parallel()
	for _, per := range []int{1, 3} { // chunks a file: the cut between two, and inside one
		src := filepath.Join(t.TempDir(), "data")
		must(t, os.MkdirAll(src, 0o755))
		for i := range 60 / per {
			b := make([]byte, per*maxData)
			_, _ = rand.Read(b)
			must(t, os.WriteFile(filepath.Join(src, fmt.Sprintf("%02d", i)), b, 0o600))
		}
		synctest.Test(t, func(t *testing.T) {
			besideOf(t, src, 60*maxData, always, func(int) time.Duration { return 2 * time.Second }, neverFails)
		})
	}
}

// Sessions as fast as the one beside them stay: no try follows within its
// pause, and little is sent again.
func TestBesideKeepsEqualSessions(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, tries, x := besideRun(t, always, func(int) time.Duration { return 2 * time.Second }, neverFails)
		// the second of its set, a try, the next try
		if len(tries) != 3 || tries[2]-tries[1] < besideFor+besidePause {
			t.Errorf("sessions opened at %v, want two tries, %v apart or more", tries, besideFor+besidePause)
		}
		if extra := x.total() - 64*maxData; extra > 4*maxData {
			t.Errorf("%d bytes sent again", extra)
		}
	})
}

// A try that cannot open is no failure of the receive, whose sessions go on.
func TestBesideOpenFails(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		took, opened, _ := besideRun(t, always, func(int) time.Duration { return 2 * time.Second }, func(n int) error {
			if n == 2 {
				return errors.New("no route")
			}
			return nil
		})
		if len(opened) < 2 {
			t.Errorf("no try in %v", took)
		}
	})
}

// A receive at its normal rate opens nothing beside its sessions, nor does
// one that crawls while Beside says no.
func TestBesideOnlyWhenSlow(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		at := func(d time.Duration) func(int) time.Duration { return func(int) time.Duration { return d } }
		for name, c := range map[string]struct {
			beside func() bool
			lag    time.Duration
		}{
			"normal":  {always, 300 * time.Millisecond},
			"not now": {func() bool { return false }, 2 * time.Second},
		} {
			took, with, _ := besideRun(t, c.beside, at(c.lag), neverFails)
			_, without, _ := besideRun(t, nil, at(c.lag), neverFails)
			if len(with) != len(without) || took < slowFor {
				t.Errorf("%s: %d sessions opened in %v, %d without Beside", name, len(with), took, len(without))
			}
		}
	})
}
