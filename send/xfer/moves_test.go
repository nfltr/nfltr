// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

// TestStripedReceiveMovesASessionWhenAsked: a session ended for a better
// path (Receiving.Moves) is one of the caller's choice, and
// costs the transfer nothing but what was on its way: however many are moved
// (more than the budget of failures, or the closes for the slow tail), the
// receive goes on, each chunk is written once and the commit is answered on a
// session it did not end.
func TestStripedReceiveMovesASessionWhenAsked(t *testing.T) {
	t.Parallel()
	for _, k := range []int{1, 2} {
		synctest.Test(t, func(t *testing.T) {
			src := tree(t, 64*maxData)
			s, err := NewSource([]string{src})
			must(t, err)
			dst := t.TempDir()
			x := &striped{t: t, s: s, run: 2, wrap: func(_ int, c net.Conn) io.ReadWriter { return slow{c, 20 * time.Millisecond} }}
			moves := make(chan func(Session) bool)
			ended := map[Session]bool{}
			var asked int
			var written int64
			more := make(chan struct{}, 1)
			stop, stopped := make(chan struct{}), make(chan struct{})
			go func() {
				defer close(stopped)
				for {
					select {
					case <-stop:
						return
					case <-more: // the sessions carried on since the last one
					}
					select {
					case moves <- func(s Session) bool {
						if ended[s] {
							t.Error("asked of a session that was ended already")
						}
						ended[s] = true
						asked++
						return true
					}:
					case <-stop:
						return
					}
				}
			}()
			first, _ := x.open(t.Context())
			a, err := ReceiveFrom(t.Context(), first, Receiving{Dir: dst, K: k, run: 2, Open: x.open, Moves: moves, Progress: func(n int64) {
				if n/(4*maxData) > written/(4*maxData) {
					select {
					case more <- struct{}{}:
					default:
					}
				}
				written = n
			}})
			close(stop)
			<-stopped
			x.wg.Wait()
			if err != nil || !a.OK {
				t.Fatalf("K %d: receive %+v, %v after %d moves", k, a, err, asked)
			}
			if asked <= 4*k {
				t.Fatalf("K %d: %d moves, want more than %d", k, asked, 4*k)
			}
			if x.oks != 1 {
				t.Errorf("K %d: %d senders read the commit's answer, want 1", k, x.oks)
			}
			if written != 64*maxData+5 {
				t.Errorf("K %d: %d bytes written, want each once: %d", k, written, 64*maxData+5)
			}
			if digest(t, src) != digest(t, dst+"/data") {
				t.Errorf("K %d: differs from the source", k)
			}
		})
	}
}
