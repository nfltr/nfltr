// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/phonebuffer"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// pipeConn is an end of a pipe as a push.Conn.
type pipeConn struct{ net.Conn }

func (c pipeConn) Reset() error { return c.Close() }

// lists answers each question for what waits with the next item, and never says
// that it was the last; it gives up after most of them.
func lists(c net.Conn, most int, next func(n int) []byte) (n int) {
	for ; n < most; n++ {
		if _, err := push.ReadBuffer(c); err != nil {
			return n
		}
		b, err := phonebuffer.Encode(phonebuffer.Listed{V: 1, Item: next(n), Ends: 1})
		if err != nil || push.WriteBuffer(c, b) != nil {
			return n
		}
	}
	return n
}

// A computer that lists the same items again and again, or ever more of them,
// ends the phone's run: it never lists more than it may keep.
func TestAListWithoutEndIsLeft(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s := l.sender("ana")
		var items [][]byte
		for n := range int64(3) {
			e, _, _ := s.itemFor(1000 + n)
			items = append(items, e)
		}
		slices.SortFunc(items, func(a, b []byte) int {
			_, x, _ := phonebuffer.OpenItem(a)
			_, y, _ := phonebuffer.OpenItem(b)
			return slices.Compare(x[:], y[:])
		})
		for name, at := range map[string]func(n int) int{
			"one item":      func(int) int { return 0 },
			"a round":       func(n int) int { return n % 3 },
			"back a little": func(n int) int { return []int{0, 2, 1}[n%3] },
		} {
			here, there := net.Pipe()
			asked := make(chan int, 1)
			const most = 50
			go func() {
				asked <- lists(there, most, func(n int) []byte { return items[at(n)] })
				_ = there.Close()
			}()
			taken := 0
			_, err := l.collector().all(t.Context(), asking{Conn: pipeConn{here}}, newRound(), func(context.Context, asking, phonebuffer.Listed) (bool, error) {
				taken++
				return true, nil
			})
			_ = here.Close()
			if n := <-asked; !errors.Is(err, xfer.ErrProtocol) || taken > len(items) || n >= most {
				t.Errorf("%s: %d questions, %d taken, %v; want ErrProtocol", name, n, taken, err)
			}
		}
	})
}

// stammers is a session at a computer that, once left bytes came from it, says
// every minute how much it has: no more than before.
type stammers struct {
	silent
	word []byte
}

func (c *stammers) Read(b []byte) (int, error) {
	if c.left > 0 {
		return c.silent.Read(b)
	}
	if len(c.word) == 0 {
		select {
		case <-c.over:
			return 0, net.ErrClosed
		case <-time.After(time.Minute): //realclock: the bubble's clock
		}
		var w wordBytes
		_ = push.WriteBufferWord(&w, push.BufferWord{Have: 1})
		c.word = w
	}
	n := copy(b, c.word)
	c.word = c.word[n:]
	return n, nil
}

type wordBytes []byte

func (w *wordBytes) Write(p []byte) (int, error) { *w = append(*w, p...); return len(p), nil }

// A computer that says again and again how much it has, and never has more, is
// left as a silent one is.
func TestAComputerThatOnlyTalksIsLeft(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s := l.sender("ana")
		first := 0
		e, _, _ := s.itemFor(1000)
		c, _, err := s.offersOn(&counted{n: &first}, e)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		a := s.leaving(sourceOf(t, map[string]string{"a": random(2 << 20)}))
		opens := 0
		a.Open = func(context.Context, phonebuffer.Deposit, []byte, int64) (push.Conn, error) {
			c, err := l.computer.open(false, 0)
			if opens++; opens == 1 && err == nil {
				c = &stammers{silent: silent{Conn: c, left: first, over: make(chan struct{})}}
			}
			return c, err
		}
		ctx, stop := context.WithTimeout(t.Context(), 10*phoneQuiet)
		defer stop()
		began := time.Now()
		if _, err := a.Run(ctx); err != nil || opens < 2 || time.Since(began) > 2*phoneQuiet {
			t.Fatalf("%v, %d sessions, %v", err, opens, time.Since(began))
		}
	})
}
