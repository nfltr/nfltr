// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"bytes"
	"io"
	"testing"
	"testing/synctest"
	"time"
)

// TestRedrainWithBacklog (spec/CarrierDrain.tla Redrain, mutant
// backlog-blocks): the reader still holds a drained carrier's frames for a
// consumer waiting in a Send when the carrier it reopened is drained in
// turn; it reads that carrier to its end into the backlog, so the reconnect
// to the next comes. Red before: it went on waiting for the consumer
// (TestCarrierFaults quic/Sw/mid hung under load).
func TestRedrainWithBacklog(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := (&Client{}).mailbox(KindShare, "tok", 0, true)
		defer m.cancel()
		m.backlog = []Frame{{Kind: FrameWord, Body: []byte{1}}} // nobody takes it: the consumer waits in a Send
		var down bytes.Buffer
		_ = WriteFrame(&down, hopNotice(NoticeFrom, 0))                // a resumed carrier's first (resume.go)
		_ = WriteFrame(&down, Frame{Kind: FrameWord, Body: []byte{2}}) // carrier 3's last frame before the relay's close
		c := m.newCarrier(struct {
			io.Reader
			io.Writer
			io.Closer
		}{&down, io.Discard, io.NopCloser(nil)}, false)
		m.cur = c
		defer c.kill() // as run does after read: its ping goroutine ends
		got := make(chan error, 1)
		go func() { _, err := m.read(c); got <- err }()
		m.drain(c) // the spare's answer: DRAIN up, the Send waits for the next carrier
		select {
		case err := <-got:
			if err != errDrainedEnd {
				t.Fatalf("read: %v, want the drained end", err)
			}
		case <-afterIn(5 * time.Second):
			t.Fatal("the reader waited for a consumer that waited for the carrier only the reader brings")
		}
		if len(m.backlog) != 2 || m.backlog[1].Body[0] != 2 {
			t.Fatalf("backlog %v: want both frames, in order", m.backlog)
		}
	})
}

// TestBacklogWatchesItsCarrier (spec/CarrierDrain.tla Reopen, mutant
// backlog-first): the reader hands a drained carrier's backlog to a
// consumer while it watches the carrier it reopened: that carrier dying
// ends the hand-over at once (the reconnect goes on), also with no
// consumer taking frames (one that waits in a Send for the reconnect).
// In a synctest bubble: the hand-over must have returned once every
// goroutine is blocked.
func TestBacklogWatchesItsCarrier(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := (&Client{}).mailbox(KindShare, "tok", 0, true)
		m.backlog = []Frame{{Kind: FrameWord, Body: []byte{1}}} // nobody takes it
		c := m.newCarrier(struct {
			io.Reader
			io.Writer
			io.Closer
		}{&bytes.Buffer{}, io.Discard, io.NopCloser(nil)}, false)
		c.kill() // the reopened carrier broke under a Send
		done := make(chan bool, 1)
		go func() { done <- m.deliverBacklog(c) }()
		synctest.Wait()
		select {
		case ok := <-done:
			if ok {
				t.Fatal("the hand-over went on over a dead carrier")
			}
		default:
			t.Error("the hand-over waits for a consumer while its carrier is dead: the reconnect never comes")
			m.cancel()
			<-done
		}
		m.cancel()
	})
}

// TestDrainOfADeadCarrierReturns (race x50 hang, TestCarrierFaults
// drain/Sw-DRAIN/silent, 81 min): a Send whose write broke holds the send
// lock while it waits for the reopen, the reopen waits for the takeover,
// and the takeover drains the carrier that broke: the drain must not wait
// for the send lock once that carrier is dead (nothing is left to drain;
// the reopen takes the takeover's carrier). Red before: drain took the
// lock unconditionally and the three waited on each other (mutant
// drain-waits-dead).
func TestDrainOfADeadCarrierReturns(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := (&Client{}).mailbox(KindShare, "tok", 0, true)
		defer m.cancel()
		c := m.newCarrier(struct {
			io.Reader
			io.Writer
			io.Closer
		}{&bytes.Buffer{}, io.Discard, io.NopCloser(nil)}, false)
		m.cur = c
		m.lockSend() // a Send whose write broke, waiting for the reopen
		defer m.unlockSend()
		c.kill()
		done := make(chan struct{})
		go func() { m.drain(c); close(done) }()
		select {
		case <-done:
		case <-afterIn(5 * time.Second): // a bound against the hang only
			t.Fatal("drain waits for the send lock over a dead carrier: Send, reopen and takeover wait on each other")
		}
	})
}
