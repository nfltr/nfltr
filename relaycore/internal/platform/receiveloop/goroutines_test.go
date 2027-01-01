// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package receiveloop

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"testing"
	"testing/synctest"
	"time"
)

// TestReceiveAndProcess_ProcessesOnTheCallersGoroutine: the loop starts one
// goroutine (the reader) and processes on the caller's. It ran an errgroup
// with two while its caller only waited: a goroutine stack held for every
// idle agent session.
func TestReceiveAndProcess_ProcessesOnTheCallersGoroutine(t *testing.T) {
	t.Parallel()
	synctest.Test(t, testProcessesOnTheCallersGoroutine)
}

func testProcessesOnTheCallersGoroutine(t *testing.T) {
	recvBlocked := make(chan struct{})
	release := make(chan struct{})
	before := bubbleGoroutines()
	done := make(chan error, 1)
	go func() { // the caller's goroutine
		first := true
		done <- ReceiveAndProcess(context.Background(), Bounds[int]{Items: 4}, "a", testLogger(),
			func() (int, error) {
				if first {
					first = false
					close(recvBlocked)
				}
				<-release
				return 0, errors.New("stream ended")
			},
			func() {},
			func(context.Context, int, time.Time) error { return nil })
	}()
	<-recvBlocked
	synctest.Wait() // let every goroutine the loop starts start
	if got := bubbleGoroutines() - before; got != 2 {
		t.Errorf("an idle loop runs %d goroutines (its caller included), want 2: the caller and the reader", got)
	}
	close(release)
	if err := <-done; err == nil || err.Error() != "stream ended" {
		t.Fatalf("ReceiveAndProcess = %v, want the reader's error", err)
	}
}

// bubbleGoroutines counts the goroutines of the calling goroutine's synctest
// bubble, so tests running in parallel beside it do not count.
func bubbleGoroutines() int {
	buf := make([]byte, 1<<20)
	self := buf[:runtime.Stack(buf, false)]
	i := bytes.Index(self, []byte("synctest bubble "))
	if i < 0 {
		panic("bubbleGoroutines called outside a synctest bubble")
	}
	bubble := self[i : i+bytes.IndexByte(self[i:], ']')+1]
	for {
		all := buf[:runtime.Stack(buf, true)]
		if len(all) < len(buf) {
			return bytes.Count(all, bubble)
		}
		buf = make([]byte, 2*len(buf))
	}
}
