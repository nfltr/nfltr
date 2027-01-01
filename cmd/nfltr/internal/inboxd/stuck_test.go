// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/send/push"
)

// TestStuckSendersKeepNobodyFromThePhone: senders that stop while they leave
// files for a sleeping phone (before the item, in the middle of it, before they
// read the last word) keep the phone from nothing that is there already, and
// another sender for no longer than the quiet time.
func TestStuckSendersKeepNobodyFromThePhone(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true, Days: 3})
		ana, cy, ben := l.sender("ana"), l.sender("cy"), l.sender("ben")
		files := map[string]string{"a": "a"}
		if _, err := ben.leave(files); err != nil {
			t.Fatal(err)
		}
		var open []push.Conn
		for _, s := range []*sender{ana, cy} {
			// before the item
			c, err := l.computer.open(false, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := (push.Grant{Address: l.computer.at.Address, Device: s.key}).OpenBuffer(c, push.BufferPut); err != nil {
				t.Fatal(err)
			}
			open = append(open, c)
			for _, size := range []int64{1 << 20, 1000} {
				e, _, _ := s.itemFor(size)
				c, _, err := s.offers(e)
				if err != nil {
					t.Fatal(err)
				}
				// half of the larger; all of the smaller, its last word unread
				go func() { _, _ = c.Write(make([]byte, min(size, 512<<10))) }()
				open = append(open, c)
			}
		}
		synctest.Wait()
		began := time.Now()
		if err := l.collect(); err != nil {
			t.Fatal(err)
		}
		l.phone.once(files)
		if d := time.Since(began); d > time.Second {
			t.Errorf("the phone waited %v", d)
		}
		if _, err := ben.leave(map[string]string{"b": "b"}); !errors.Is(err, push.BufferRefusal(push.BufferBusy)) {
			t.Errorf("with every place taken: %v", err)
		}
		time.Sleep(2*waitingQuiet + waitingWord)
		var over atomic.Int64
		for _, c := range open {
			go func() {
				if n, _ := io.Copy(io.Discard, c); n == 0 { // else it waited for its word to be read
					over.Add(1)
				}
			}()
		}
		synctest.Wait()
		if n := over.Load(); n != int64(len(open)) {
			t.Errorf("%d of %d stuck sessions have ended", n, len(open))
		}
		if _, err := ben.leave(map[string]string{"b": "b"}); err != nil {
			t.Errorf("another sender, after the quiet time: %v", err)
		}
		for _, c := range open {
			_ = c.Close()
		}
	})
}
