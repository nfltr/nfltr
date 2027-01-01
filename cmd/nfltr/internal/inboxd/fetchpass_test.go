// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"context"
	"fmt"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relay/client/phonebuffer"
	"github.com/nfltr/nfltr/send/push"
)

// passBook is a phone's passes, over its restarts: a pass stays an item's until it is
// used up (anoncli.PickPass), and each session is a relayed one that needs one.
type passBook struct {
	of   map[phonebuffer.ID]string
	used map[string]int
	made int
}

// bookPass is the fetchPass of one run.
type bookPass struct {
	b   *passBook
	now phonebuffer.ID
	at  string
}

func (p *bookPass) lent() string        { return p.at }
func (p *bookPass) pays(push.Conn) bool { return p.at != "" }
func (p *bookPass) fetched(_ context.Context, name string) {
	for id, have := range p.b.of {
		if have == name { // else it was dropped before the app died
			delete(p.b.of, id)
			p.b.used[name]++
			p.at = ""
		}
	}
}
func (p *bookPass) end(context.Context, bool, bool) { p.at = "" }

// TestAFetchPaysOnceAtEachKill: a phone that is killed at any of its writes while it
// fetches two items with a pass each has the files once, and one pass is used up for
// each item: not two, where it died before the pass was noted as used, and not none.
func TestAFetchPaysOnceAtEachKill(t *testing.T) {
	t.Parallel()
	for _, power := range []bool{false, true} {
		t.Run(fmt.Sprintf("power=%t", power), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				at := map[string]bool{}
				for n, killed := 1, "-"; killed != ""; n++ {
					killed = payAt(t, power, n)
					at[killed] = true
				}
				if !at["settle"] || !at["settled"] {
					t.Errorf("killed at %v", at)
				}
			})
		})
	}
}

func payAt(t *testing.T, power bool, n int) (killed string) {
	files := []map[string]string{{"a.bin": random(600_000)}, {"b.bin": random(500_000)}}
	l := newBufLab(t, ForPhones{On: true})
	s := l.sender("ana")
	for _, f := range files {
		if _, err := s.leave(f); err != nil {
			t.Fatal(err)
		}
	}
	l.phone.kill = func(step string) bool {
		if n--; n != 0 {
			return false
		}
		killed = step
		return true
	}
	l.phone.start()
	b := &passBook{of: map[phonebuffer.ID]string{}, used: map[string]int{}}
	for try := 0; ; try++ {
		c := l.collector()
		p := &bookPass{b: b}
		c.Pass = p
		open := c.Open
		c.Open = func(ctx context.Context, id phonebuffer.ID, left int64) (push.Conn, error) {
			if b.of[id] == "" {
				b.made++
				b.of[id] = fmt.Sprintf("pass %d", b.made)
			}
			p.now, p.at = id, b.of[id]
			return open(ctx, id, left)
		}
		err := c.Run(t.Context())
		if l.phone.dead {
			if l.phone.stop(); power {
				l.phone.unsynced(t)
			}
			l.phone.start()
		}
		if err == nil && len(l.computer.sealed()) == 0 {
			break
		}
		if try == 5 {
			t.Fatalf("killed at %s: it is not fetched: %v", killed, err)
		}
	}
	l.phone.once(map[string]string{"a.bin": files[0]["a.bin"], "b.bin": files[1]["b.bin"]})
	total := 0
	for name, n := range b.used {
		if total += n; n != 1 {
			t.Errorf("killed at %s: %s counts %d times", killed, name, n)
		}
	}
	if total != 2 {
		t.Errorf("killed at %s: %d passes are used up for two items", killed, total)
	}
	if t.Failed() {
		t.FailNow()
	}
	return killed
}
