// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package receiveloop

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

// source is a stream of n items of size bytes, then an error; read counts
// the ones taken.
func source(n, size int, read *int) func() (int, error) {
	return func() (int, error) {
		if *read == n {
			return 0, errors.New("end")
		}
		*read++
		return size, nil
	}
}

// TestBoundsBytes: the loop reads no more than Bytes ahead of its
// processor, an item over Bytes passes alone, and every item is processed.
func TestBoundsBytes(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ size, ahead int }{
		"under the bound": {30, 3},  // 90 of 100 bytes
		"over the bound":  {250, 1}, // each alone
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				const n = 50
				read, done, gate := 0, 0, make(chan struct{})
				ended := make(chan error, 1)
				go func() {
					ended <- ReceiveAndProcess(context.Background(), Bounds[int]{Items: 1000, Bytes: 100, Size: func(v int) int { return v }}, "a", testLogger(),
						source(n, c.size, &read), func() {}, func(context.Context, int, time.Time) error { <-gate; done++; return nil })
				}()
				for i := range n {
					synctest.Wait()
					// one being processed, c.ahead queued, one in the reader's hand
					if want := min(i+c.ahead+2, n); read != want {
						t.Fatalf("%d processed: %d read, want %d", i, read, want)
					}
					gate <- struct{}{}
				}
				if err := <-ended; err == nil || done != n {
					t.Fatalf("%d of %d processed, %v", done, n, err)
				}
			})
		})
	}
}

// TestBoundsHold: each item is charged from its read until it was
// processed; a refused one ends the loop with the budget's error, and
// whatever way the loop ends nothing stays charged.
func TestBoundsHold(t *testing.T) {
	t.Parallel()
	over, bad := errors.New("over budget"), errors.New("bad item")
	for name, c := range map[string]struct {
		budget  int
		items   int
		process error
		want    error
	}{
		"over the budget":  {250, 8, nil, over},
		"processor failed": {1 << 20, 50, bad, bad},
		"stream ended":     {1 << 20, 8, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				held, read := make(chan int, 1), 0
				held <- 0
				gate := make(chan struct{})
				ended := make(chan error, 1)
				go func() {
					ended <- ReceiveAndProcess(context.Background(), Bounds[int]{Items: 10, Size: func(v int) int { return v },
						Hold: func(n int) error {
							h := <-held
							if h+n > c.budget {
								held <- h
								return over
							}
							held <- h + n
							return nil
						},
						Release: func(n int) { held <- <-held - n },
					}, "a", testLogger(), source(c.items, 100, &read), func() {}, func(context.Context, int, time.Time) error { <-gate; return c.process })
				}()
				synctest.Wait()
				if h := <-held; h == 0 || h > c.budget {
					t.Fatalf("%d charged of %d with items waiting", h, c.budget)
				} else {
					held <- h
				}
				close(gate)
				if err := <-ended; err == nil || c.want != nil && !errors.Is(err, c.want) {
					t.Fatalf("ended with %v, want %v", err, c.want)
				}
				if h := <-held; h != 0 {
					t.Fatalf("%d bytes still charged once the loop ended", h)
				}
			})
		})
	}
}
