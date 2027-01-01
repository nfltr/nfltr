// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/send/xfer"
)

// placed gives turns names, and says which were cut.
type placed struct {
	p   Turns
	cut []string
}

func (l *placed) turn(name string) *Turn {
	return &Turn{cut: func() { l.cut = append(l.cut, name) }}
}

func (l *placed) in(t *testing.T, name string, bytes int) (x *Turn, leave func()) {
	t.Helper()
	x = l.turn(name)
	leave, err := l.p.Wait(t.Context(), 100, x, nil)
	if err != nil {
		t.Fatal(err)
	}
	x.begin()
	x.got(bytes)
	return x, leave
}

// Who has had a place for its time goes when another needs it, the slowest
// first. What a receive does with what it holds is not its sender's time.
func TestTheSlowestGoesFirst(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var l placed
		l.in(t, "fast", 1000)
		slow, _ := l.in(t, "slow", 10)
		works, _ := l.in(t, "works", 0)
		had, _ := l.in(t, "worked", 1)
		works.busy(true)
		had.busy(true)
		time.Sleep(time.Minute)
		had.busy(false)
		time.Sleep(RecvTurn - time.Minute)
		for i, want := range [][]string{{"slow"}, {"slow", "fast"}, {"slow", "fast"}} {
			if _, ok := l.p.Now(4, l.turn("new")); !slices.Equal(l.cut, want) || ok != (i < 2) {
				t.Errorf("cut %q, want %q (%v)", l.cut, want, ok)
			}
		}
		if !slow.ended() {
			t.Error("the slowest is not ended")
		}
		time.Sleep(time.Minute)
		if _, ok := l.p.Now(4, l.turn("new")); !ok || !slices.Equal(l.cut, []string{"slow", "fast", "worked"}) {
			t.Errorf("then %q, %v", l.cut, ok)
		}
	})
}

// Those who wait get a place in the order they came, each once one is free or
// had its time; one that waits for too long is told, and one that gives up
// holds up nobody.
func TestThePlacesGoInTurn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var l placed
		busy := &xfer.Refusal{Word: RefusedBusy}
		type end struct {
			name string
			err  error
			at   time.Duration
		}
		var mu sync.Mutex
		var got []end
		began := time.Now()
		wait := func(ctx context.Context, name string) {
			x := &Turn{}
			left := make(chan struct{})
			x.cut = func() { close(left) }
			go func() {
				leave, err := l.p.Wait(ctx, 1, x, busy)
				mu.Lock()
				got = append(got, end{name, err, time.Since(began).Round(time.Second)})
				mu.Unlock()
				if err == nil {
					x.begin()
					<-left
					leave()
				}
			}()
			synctest.Wait()
		}
		ctx, stop := context.WithCancel(t.Context())
		for _, name := range []string{"a", "b"} {
			wait(t.Context(), name)
		}
		wait(ctx, "gives up")
		stop()
		time.Sleep(time.Minute) // else c's place comes as its own wait ends: RecvLine is two turns
		wait(t.Context(), "c")
		wait(t.Context(), "late")
		time.Sleep(RecvLine + time.Second)
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		want := []end{{"a", nil, 0}, {"gives up", context.Canceled, 0}, {"b", nil, RecvTurn}, {"c", nil, 2 * RecvTurn}}
		if len(got) != len(want)+1 || !slices.EqualFunc(got[:len(want)], want, func(a, b end) bool { return a.name == b.name && errors.Is(a.err, b.err) && a.at == b.at }) {
			t.Errorf("got %v\nwant %v", got, want)
		} else if last := got[len(got)-1]; !errors.Is(last.err, busy) || last.at != RecvLine+time.Minute {
			t.Errorf("the last: %+v", last)
		}
		l.p.mu.Lock()
		in := slices.Clone(l.p.in)
		l.p.mu.Unlock()
		for _, x := range in {
			x.end()
		}
	})
}
