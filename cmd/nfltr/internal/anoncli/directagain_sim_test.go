// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli/sharelab"
)

// A share that ran direct, lost that path and has one again: how long its
// bytes go over the relay after that.

// lostPath is what takes a share's direct path away.
type lostPath struct {
	name  string
	gone  time.Duration // nothing of the side passes for so long (0: its address changes)
	sides []int         // whose (nil: one, by the seed)
	told  bool          // the device says that its network changed
	udp   bool          // gone: only between the two sides, their relay works
	never time.Duration // the share starts with no direct path and has none for so long, then the sides change
}

var lostPaths = []lostPath{
	{name: "blackout", gone: 6 * time.Second},
	{name: "blackout-told", gone: 6 * time.Second, told: true},
	{name: "receiver-moved", sides: []int{sharelab.Receiver}, told: true},
	{name: "sender-moved", sides: []int{sharelab.Sender}, told: true},
	{name: "both-moved", sides: []int{sharelab.Sender, sharelab.Receiver}, told: true},
	{name: "receiver-moved-untold", sides: []int{sharelab.Receiver}},
	{name: "sender-moved-untold", sides: []int{sharelab.Sender}},
	{name: "direct-gone-6", gone: 6 * time.Second, udp: true},
	{name: "direct-gone-20", gone: 20 * time.Second, udp: true},
	{name: "relayed-sender-moved", never: 25 * time.Second, sides: []int{sharelab.Sender}, told: true},
	{name: "relayed-receiver-moved", never: 25 * time.Second, sides: []int{sharelab.Receiver}, told: true},
}

// timeline is a share's path changes since t0.
type timeline struct {
	mu sync.Mutex
	t0 time.Time
	s  []string
}

func (l *timeline) add(what string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.s = append(l.s, fmt.Sprintf("%s@%.2f", what, time.Since(l.t0).Seconds()))
}

func (l *timeline) from(t0 time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.t0, l.s = t0, nil
}

func (l *timeline) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.s, " ")
}

// directAgain runs a share on p that goes direct and loses the path as c
// says: how long after there was a direct path again its bytes went that
// way. whole: the share then runs to its end and its file is compared; else
// it is cancelled there.
func directAgain(t *testing.T, seed uint64, p sharelab.Path, loss float64, c lostPath, whole bool) (again time.Duration) {
	t.Helper()
	likeNow()
	nf1Viper()
	rnd := rand.New(rand.NewPCG(seed, 7)) // #nosec G404 -- a seed's
	l := sharelab.Split(t, simNF1Host, seed, p, loss, [2]int64{256 << 10, 256 << 10})
	l.Reach()
	if c.never > 0 {
		l.CutDirect()
	}
	size := 80 << 20
	if whole { // enough to be under way once it is direct again
		size = 8 << 20
		if c.never+c.gone >= 20*time.Second {
			size = 20 << 20
		}
	}
	var envs [2]*env
	for side := range envs {
		envs[side] = Lab{HTTP: l.HTTPOf[side], List: l.List, NF1: l.NF1, Sender: l.Sender, Receiver: l.Receiver}.env()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	sctx, rctx := withEnv(ctx, envs[sharelab.Sender]), withEnv(ctx, envs[sharelab.Receiver])
	b := make([]byte, size)
	_, _ = rand.NewChaCha8([32]byte{byte(seed)}).Read(b)
	src, dir := filepath.Join(t.TempDir(), "file.bin"), t.TempDir()
	must(t, os.WriteFile(src, b, 0o600))
	o, err := Share(sctx, l.Home, []string{src})
	must(t, err)
	done := make(chan error, 1)
	go func() { _, err := o.Run(sctx, nil, nil); done <- err }()
	tg, err := ParseTarget(l.Own, o.Code)
	must(t, err)
	in, err := Claim(rctx, tg)
	must(t, err)
	line := &timeline{t0: time.Now()}
	in.OnPath = func(_ bool, why string) { line.add(why) }
	acted := make(chan struct{})
	go func() {
		defer close(acted)
		for l.WatchDirect(time.Now()); c.never == 0 && l.DirectAt().IsZero(); {
			if !sleepOr(ctx, 50*time.Millisecond) {
				return
			}
		}
		sides := c.sides
		if sides == nil {
			sides = []int{int(seed % 2)} // #nosec G115 -- 0 or 1
		}
		age := time.Duration(1+rnd.IntN(40))*time.Second + time.Duration(rnd.IntN(1000))*time.Millisecond
		if whole {
			age = min(age, 5*time.Second)
		}
		age += c.never
		if !sleepOr(ctx, age) {
			return
		}
		line.from(time.Now())
		for _, side := range sides {
			switch {
			case c.udp:
				l.CutDirect()
			case c.gone > 0:
				l.Silence(side, c.gone)
			default:
				l.Move(side)
			}
		}
		if !sleepOr(ctx, c.gone) {
			return
		}
		l.OpenDirect()
		there := time.Now()
		l.WatchDirect(there)
		if c.told {
			for _, side := range sides {
				envs[side].dev.Changed()
			}
		}
		for l.DirectAt().IsZero() {
			if !sleepOr(ctx, 10*time.Millisecond) {
				return
			}
		}
		again = l.DirectAt().Sub(there)
		t.Logf("AGAIN\t%s\t%s\t%d\t%.2f\tage %.1f\t%s", p, c.name, seed, again.Seconds(), age.Seconds(), line)
		if !whole {
			cancel()
		}
	}()
	_, rerr := in.Accept(rctx, dir, nil)
	serr := <-done
	if whole {
		if rerr != nil || serr != nil {
			t.Errorf("accept %v, run %v (%s)", rerr, serr, line)
		} else if got, err := os.ReadFile(filepath.Join(dir, "file.bin")); err != nil || !bytes.Equal(got, b) {
			t.Errorf("the received file is not the sent one (%d bytes, want %d): %v", len(got), size, err)
		}
	}
	cancel()
	<-acted
	if again == 0 {
		t.Errorf("no byte went direct again: accept %v, run %v (%s); %s", rerr, serr, line, l.Stats())
	}
	return again
}

// started is about when quic-go's clock started. It reads times before that,
// as a bubble's first 26 years are, as negative, and then a path probe's
// place in its list, which has no time, as one sent after now: the
// connection's loss timer fires again and again at one instant, and the
// bubble never ends. A side whose address changes has its path probed.
var started = time.Now()

// likeNow lets the bubble's clock pass started, before any connection.
func likeNow() { sleepOr(context.Background(), time.Until(started)+time.Hour) }

// sleepOr waits d on the bubble's clock; false: ctx ended.
func sleepOr(ctx context.Context, d time.Duration) bool {
	w, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	<-w.Done()
	return ctx.Err() == nil
}

// TestDirectAgainTimes prints the times (DIRECTAGAIN_SEEDS=50 for the
// numbers in the design; none: skipped).
func TestDirectAgainTimes(t *testing.T) {
	t.Parallel()
	n, _ := strconv.Atoi(os.Getenv("DIRECTAGAIN_SEEDS"))
	if n == 0 {
		t.Skip("DIRECTAGAIN_SEEDS is not set")
	}
	for _, p := range []sharelab.Path{sharelab.Direct, sharelab.Chained} {
		for _, c := range lostPaths {
			t.Run(string(p)+"/"+c.name, func(t *testing.T) {
				t.Parallel()
				var mu sync.Mutex
				var all []time.Duration
				t.Run("runs", func(t *testing.T) {
					for seed := range n {
						t.Run(fmt.Sprint(seed), func(t *testing.T) {
							t.Parallel()
							synctest.Test(t, func(t *testing.T) {
								d := directAgain(t, uint64(seed), p, 0.005, c, false) // #nosec G115 -- a seed
								mu.Lock()
								all = append(all, d)
								mu.Unlock()
							})
						})
					}
				})
				slices.Sort(all)
				if len(all) == 0 {
					return
				}
				t.Logf("TIMES\t%s\t%s\t%d runs\tmedian %.2f\tp90 %.2f\tworst %.2f", p, c.name, len(all), all[len(all)/2].Seconds(), all[len(all)*9/10].Seconds(), all[len(all)-1].Seconds())
			})
		}
	}
}

// directAgainBounds is the longest from "a direct path is there again" to
// "bytes go direct" that a share may take after each way to lose the path.
// An end that says its network changed: a test of the path and a round. One
// that says nothing, its address gone: the path's own silence (1.5 s + 3 s)
// before the round.
var directAgainBounds = map[string]time.Duration{
	"blackout": 3 * time.Second, "blackout-told": 3 * time.Second,
	"receiver-moved": 4 * time.Second, "sender-moved": 4 * time.Second, "both-moved": 4 * time.Second,
	"receiver-moved-untold": 7 * time.Second, "sender-moved-untold": 7 * time.Second,
	"direct-gone-6": 3 * time.Second,
	// the round that ran while there was no path has to end first
	"relayed-sender-moved": 7 * time.Second, "relayed-receiver-moved": 7 * time.Second,
	// nobody can say that the path is back: the slow retry
	"direct-gone-20": 25 * time.Second,
}

// TestDirectAgain: a share that lost its direct path is direct again within
// directAgainBounds, and its file is the one sent: no byte lost, doubled or
// out of order over the change from the direct path to the relayed one and
// back, with one relay and with a chained claim.
func TestDirectAgain(t *testing.T) {
	t.Parallel()
	first, n := sharelab.Seeds()
	for _, p := range []sharelab.Path{sharelab.Direct, sharelab.Chained} {
		for _, c := range lostPaths {
			for seed := first; seed < first+n; seed++ {
				t.Run(fmt.Sprintf("%s/%s/%d", p, c.name, seed), func(t *testing.T) {
					t.Parallel()
					synctest.Test(t, func(t *testing.T) {
						if took, most := directAgain(t, seed, p, 0.005, c, true), directAgainBounds[c.name]; took > most {
							t.Errorf("direct again %.2f s after there was a path, want %v", took.Seconds(), most)
						}
					})
				})
			}
		}
	}
}

// TestDirectNeverLeavesTheRelayAlone: a share between two networks that let
// no datagram of each other in runs over its relay second by second while
// the direct path is tried, and it is tried ever less often: 120 datagrams
// in the first 3 minutes, none in the fourth, then one round (15) each 10
// minutes.
func TestDirectNeverLeavesTheRelayAlone(t *testing.T) {
	t.Parallel()
	for _, p := range []sharelab.Path{sharelab.Direct, sharelab.Chained} {
		t.Run(string(p), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { directNever(t, p) })
		})
	}
}

func directNever(t *testing.T, p sharelab.Path) {
	likeNow()
	nf1Viper()
	const rate, minutes = 128 << 10, 4
	l := sharelab.Split(t, simNF1Host, 1, p, 0, [2]int64{rate, rate})
	l.Reach()
	l.CutDirect()
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	var ends [2]context.Context
	for side := range ends {
		ends[side] = withEnv(ctx, Lab{HTTP: l.HTTPOf[side], List: l.List, NF1: l.NF1, Sender: l.Sender, Receiver: l.Receiver}.env())
	}
	b := make([]byte, rate*60*(minutes+1))
	_, _ = rand.NewChaCha8([32]byte{1}).Read(b)
	src := filepath.Join(t.TempDir(), "file.bin")
	must(t, os.WriteFile(src, b, 0o600))
	o, err := Share(ends[sharelab.Sender], l.Home, []string{src})
	must(t, err)
	done := make(chan error, 1)
	go func() { _, err := o.Run(ends[sharelab.Sender], nil, nil); done <- err }()
	tg, err := ParseTarget(l.Own, o.Code)
	must(t, err)
	in, err := Claim(ends[sharelab.Receiver], tg)
	must(t, err)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		defer cancel()
		if !sleepOr(ctx, 5*time.Second) { // the start
			return
		}
		var tries []int64
		slow, had := int64(rate), l.GotRelayed()
		for range minutes {
			was := l.Barred()
			for range 60 {
				if !sleepOr(ctx, time.Second) {
					t.Error("the share ended early")
					return
				}
				got := l.GotRelayed()
				slow, had = min(slow, got-had), got
			}
			tries = append(tries, l.Barred()-was)
		}
		t.Logf("NEVER\t%s\tslowest second %d%% of the line, datagrams of tries by the minute %v", p, 100*slow/rate, tries)
		if slow < rate/2 { // the congestion control's own look at the round trip, each 10 s, takes a quarter
			t.Errorf("a second with %d bytes on a line of %d a second: the tries held the relayed bytes up", slow, rate)
		}
		var all int64
		for _, n := range tries {
			all += n
		}
		if all > 180 || tries[0] > 100 || all-tries[0]-tries[1]-tries[2] > 30 {
			t.Errorf("datagrams of tries by the minute %v, want 100 in the first, 180 in all and 30 after the third at most", tries)
		}
	}()
	_, _ = in.Accept(ends[sharelab.Receiver], t.TempDir(), nil)
	cancel()
	<-done
	<-watched
}
