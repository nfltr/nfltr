// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1/visitor"
)

// While its direct path forms, a page's send has under way what keeps the relay
// busy and no more: a cut loses it, and the direct path's signalling waits
// behind it. Near a relay that is a few chunks, far from it more, two seconds of
// it at most, and two chunks however slow it is.
func TestPageSendUnderWay(t *testing.T) {
	t.Parallel()
	const chunk = int64(pageChunk)
	for name, c := range map[string]struct {
		trip     time.Duration // until the first chunk landed
		rate     int64         // of the relay after it, bytes a second
		from, to int64         // the bytes under way
	}{
		"near":     {time.Second / 32, 8 << 20, 2 * chunk, 4 * chunk},
		"far":      {300 * time.Millisecond, 8 << 20, 7 << 20, 8 << 20},
		"very far": {2 * time.Second, 8 << 20, 14 << 20, 17 << 20},
		"slow":     {2 * time.Second, chunk / 2, 2 * chunk, 2 * chunk},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				size, held := int64(1<<30), int64(0)
				p := &pageDialer{d: &visitor.Direct{}, remaining: func() int64 { return size - held }}
				p.sending()
				p.transferring()
				p.holds(0)
				time.Sleep(c.trip)
				for range 1000 { // until the speed so far is the relay's
					held += chunk
					p.holds(held)
					time.Sleep(time.Duration(float64(chunk) / float64(c.rate) * float64(time.Second)))
				}
				n := int64(0)
				for n < size/2 && goes(p, size-held-n) {
					n += chunk
				}
				if n < c.from || n > c.to {
					t.Errorf("%d bytes under way on the relay, want %d to %d", n, c.from, c.to)
				}
			})
		})
	}
}

// goes is whether p lets the next chunk go, with left bytes to send.
func goes(p *pageDialer, left int64) bool {
	over, went := make(chan struct{}), make(chan struct{})
	go func() { p.leave(left, over); close(went) }()
	synctest.Wait()
	select {
	case <-went:
		return true
	default:
		close(over)
		<-went
		return false
	}
}
