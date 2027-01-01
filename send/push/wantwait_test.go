// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/send/xfer"
)

// muteSession is a session with a service that takes the offer and never says what
// it wants, or after a while.
type muteSession struct{ net.Conn }

func (c muteSession) Reset() error { return c.Close() }

// A service that takes the offer and never asks for a byte ends the send in a
// bounded time, its connection alive all the while; one that takes long to look
// through what it has is waited for.
func TestAServiceThatAsksForNothingIsLeft(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src, err := xfer.NewSourceFiles([]xfer.Item{{Path: "d"}}, "")
		if err != nil {
			t.Fatal(err)
		}
		var opened []net.Conn
		open := func() (muteSession, error) {
			here, there := net.Pipe()
			opened = append(opened, here)
			go func() { _, _ = io.Copy(io.Discard, there); _ = there.Close() }()
			return muteSession{here}, nil
		}
		first, _ := open()
		began := time.Now()
		over := make(chan error, 1)
		go func() {
			fin, _, last := Stripe(t.Context(), src, 1, first, open, func(s muteSession, _ bool) { _ = s.Close() }, new(Said), new(atomic.Int64), nil, func() {})
			if fin != nil {
				t.Errorf("an answer: %+v", fin)
			}
			over <- last
		}()
		const most = 2 * time.Hour
		late, cancel := context.WithTimeout(t.Context(), most)
		defer cancel()
		select {
		case err := <-over:
			if err == nil || time.Since(began) < 45*time.Minute {
				t.Errorf("%v after %v: a service may wait for a place, or read what it has", err, time.Since(began))
			}
		case <-late.Done():
			t.Errorf("the send runs after %v", most)
		}
		for _, c := range opened { // as the callers do
			_ = c.Close()
		}
	})
}
