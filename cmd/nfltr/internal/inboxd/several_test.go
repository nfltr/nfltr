// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/phonebuffer"
	"github.com/nfltr/nfltr/send/push"
)

// TestASenderTriesTheNextComputer: a computer that does not take the files holds
// them up for a moment only: the next one in the phone's order takes them, and
// the sender hears what that one does with a copy.
func TestASenderTriesTheNextComputer(t *testing.T) {
	t.Parallel()
	hang := func(ctx context.Context, _ *bufLab) (push.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
	for name, c := range map[string]struct {
		do    func(*bufLab, *sender)
		open  func(context.Context, *bufLab) (push.Conn, error)
		never bool // it is not asked again for these files
	}{
		"off":         {do: func(l *bufLab, _ *sender) { l.computer.stop() }},
		"not reached": {open: hang},
		"its switch":  {do: func(l *bufLab, _ *sender) { _ = l.computer.v.S.SetForPhones(ForPhones{}) }, never: true},
		"full": {do: func(l *bufLab, _ *sender) {
			l.computer.v.Waiting.Free = func(string) (int64, bool) { return 1000, true }
		}},
		"before this": {do: func(l *bufLab, _ *sender) { l.computer.v.Waiting = nil }, never: true},
		"says nothing": {open: func(_ context.Context, l *bufLab) (push.Conn, error) {
			c, err := l.computer.open(false, 0)
			return &silent{Conn: c, over: make(chan struct{})}, err
		}},
		"ended": {never: true, do: func(l *bufLab, s *sender) {
			l.ends = []SenderEnd{{s.pub(), time.Now().Unix()}}
			if err := l.collect(); err != nil {
				l.t.Fatal(err)
			}
		}},
	} {
		for _, keep := range [][2]bool{{false, false}, {false, true}, {true, false}} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					l := newBufLab(t, ForPhones{On: true, Keep: keep[0]})
					next := l.another(ForPhones{On: true, Keep: keep[1]})
					s := l.sender("ana")
					s.also(next)
					if c.do != nil {
						c.do(l, s)
					}
					a := s.leaving(sourceOf(t, someFiles))
					a.Never = map[string]bool{}
					open := a.Open
					a.Open = func(ctx context.Context, d phonebuffer.Deposit, signed []byte, n int64) (push.Conn, error) {
						if c.open != nil && d.Address == l.computer.door.Address {
							return c.open(ctx, l)
						}
						return open(ctx, d, signed, n)
					}
					began := time.Now()
					got, err := a.Run(t.Context())
					if err != nil || got.Ends == 0 || got.Copy != keep[1] || time.Since(began) > 2*leaveNext {
						t.Fatalf("%+v, %v after %v", got, err, time.Since(began))
					}
					if len(l.computer.sealed()) != 0 || len(next.computer.sealed()) != 1 {
						t.Error("it is not at the next one alone")
					}
					if a.Never[l.computer.door.Address] != c.never || len(a.Never) > 1 {
						t.Errorf("not asked again: %v", a.Never)
					}
					if err := next.collect(); err != nil {
						t.Fatal(err)
					}
					l.phone.once(someFiles)
				})
			})
		}
	}
}

// TestNoComputerTakesIt: each is asked, and the sender hears why.
func TestNoComputerTakesIt(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		next := l.another(ForPhones{On: true, Keep: true})
		s := l.sender("ana")
		s.also(next)
		for _, b := range []*bufLab{l, next} {
			b.computer.v.Waiting.Free = func(string) (int64, bool) { return 1000, true }
		}
		if got, err := s.leave(someFiles); !errors.Is(err, push.BufferRefusal(push.BufferFull)) {
			t.Fatalf("both full: %+v, %v", got, err)
		}
		next.computer.v.Waiting.Free = nil
		if got, err := s.leave(someFiles); err != nil || !got.Copy {
			t.Errorf("asked again: %+v, %v", got, err)
		}
	})
}

// TestFilesAtTwoComputersComeOnce: the first computer had all of it, and its last
// word was lost: the item is at the next one too. The phone takes it once, in
// whatever order it asks them, or both at once, and neither keeps it.
func TestFilesAtTwoComputersComeOnce(t *testing.T) {
	t.Parallel()
	for _, keep := range [][2]bool{{false, false}, {true, true}, {false, true}, {true, false}} {
		for _, order := range []string{"first", "next", "both at once", "killed between"} {
			t.Run(order, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					l := newBufLab(t, ForPhones{On: true, Keep: keep[0]})
					next := l.another(ForPhones{On: true, Keep: keep[1]})
					s := l.sender("ana")
					s.also(next)
					if got, err := s.leave(someFiles); err != nil || got.Copy != keep[0] {
						t.Fatalf("%+v, %v", got, err)
					}
					l.computer.stop()
					if got, err := s.leave(someFiles); err != nil || got.Copy != keep[1] {
						t.Fatalf("%+v, %v", got, err)
					}
					l.computer.start()
					if len(l.computer.sealed()) != 1 || len(next.computer.sealed()) != 1 {
						t.Fatal("it is not at both")
					}
					all := []*bufLab{l, next}
					switch order {
					case "next":
						slices.Reverse(all)
					case "both at once":
						var mu sync.Mutex
						brings := map[phonebuffer.ID]bool{}
						var runs sync.WaitGroup
						for _, b := range all {
							c := b.collector()
							c.Alone = func(id phonebuffer.ID) (func(), bool) {
								mu.Lock()
								defer mu.Unlock()
								if brings[id] {
									return nil, false
								}
								brings[id] = true
								return func() { mu.Lock(); defer mu.Unlock(); delete(brings, id) }, true
							}
							runs.Go(func() { _ = c.Run(t.Context()) })
						}
						runs.Wait()
					case "killed between":
						l.phone.kill = func(step string) bool { return step == "sign" }
						if err := l.collect(); !errors.Is(err, errKilled) {
							t.Fatalf("not killed: %v", err)
						}
						l.phone.kill = nil
						l.phone.start()
						slices.Reverse(all)
					}
					for _, b := range all {
						if err := b.collect(); err != nil {
							t.Fatal(err)
						}
					}
					l.phone.once(someFiles)
					for i, b := range all {
						if n := b.computer.sealed(); len(n) != 0 {
							t.Errorf("%d items stay at %d", len(n), i)
						}
					}
					for i, b := range []*bufLab{l, next} {
						if keep[i] {
							b.computer.once(someFiles)
						} else {
							b.computer.reads(t, false)
						}
					}
					if got, err := s.leave(someFiles); err != nil || !got.Has {
						t.Errorf("after it arrived: %+v, %v", got, err)
					}
				})
			})
		}
	}
}

// TestAnEndIsForOneComputer: the phone takes leave of one of its computers: that
// one takes nothing more, and the other goes on.
func TestAnEndIsForOneComputer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		next := l.another(ForPhones{On: true})
		s := l.sender("ana")
		s.also(next)
		if _, err := s.leave(someFiles); err != nil {
			t.Fatal(err)
		}
		c := l.collector()
		c.Leave, c.Told = true, func(SenderEnd) {}
		if err := c.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
		l.phone.once(someFiles)
		s.kept = nil
		if _, err := s.leave(map[string]string{"b": "b"}); err != nil {
			t.Fatal(err)
		}
		if len(l.computer.sealed()) != 0 || len(next.computer.sealed()) != 1 {
			t.Error("it is not at the other one")
		}
	})
}

// TestOneBadWordOfANotice: a notice of which a word is not the phone's names none.
func TestOneBadWordOfANotice(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s := l.sender("ana")
		s.also(l.another(ForPhones{On: true, Keep: true}))
		a, phone := s.leaving(sourceOf(t, someFiles)), l.own.Device().Public().(ed25519.PublicKey)
		if all := NoticeOf(a.Notice, phone, s.pub(), time.Now()); len(all) != 2 || !Copies(all) || Copies(all[:1]) {
			t.Fatalf("%d computers", len(all))
		}
		a.Notice[len(a.Notice)-40] ^= 1
		if all := NoticeOf(a.Notice, phone, s.pub(), time.Now()); all != nil {
			t.Errorf("%d computers", len(all))
		}
		if _, err := a.Run(t.Context()); !errors.Is(err, push.BufferRefusal(push.BufferOver)) {
			t.Errorf("left: %v", err)
		}
	})
}
