// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"testing"
	"testing/synctest"
	"time"
)

// A receive is as fast as the slower of its path and its disk: over a
// path of R bytes a second into a disk that writes W bytes a second and
// takes a while to sync, one 180 MB file (a phone's video) moves at 0.8 of
// min(R, W) or better. The receive reads the session's next frame while
// it writes a chunk, so neither a steady path nor a steady disk waits for
// the other.
//
// The last case is a disk that stops now and then (a phone's flash: 0.4 s
// in every 8 MiB) and is fast between: the receive reads only one frame
// (256 KiB) ahead of its writes, so the path stands still for each stop
// and the bytes it could have carried meanwhile are not made up after it.
// The floor there is what holds today, not 0.8: Stages.Stalled is the
// time lost, and a transport's own receive window (not modelled) hides
// part of it.
func TestReceiveIsAsFastAsThePathAndTheDisk(t *testing.T) {
	t.Parallel()
	if traceOn {
		t.Skip("720 chunks a trace (minutes of TLC each): the delivered tests are the traced cases")
	}
	const size, mib = 180 << 20, 1 << 20
	src := bigFile(t, size)
	for _, c := range []struct {
		name       string
		path, disk int64         // bytes a second
		sync       time.Duration // the file's sync
		stop       time.Duration // the disk stops this long in every 8 MiB
		floor      float64       // of min(path, disk's mean)
	}{
		{"path 10 MiB/s, disk 40 MiB/s", 10 * mib, 40 * mib, 500 * time.Millisecond, 0, 0.8},
		{"path 40 MiB/s, disk 10 MiB/s", 40 * mib, 10 * mib, 500 * time.Millisecond, 0, 0.8},
		{"path 10 MiB/s, disk 10 MiB/s", 10 * mib, 10 * mib, 500 * time.Millisecond, 0, 0.8},
		{"path 10 MiB/s, disk 40 MiB/s that stops", 10 * mib, 40 * mib, 500 * time.Millisecond, 400 * time.Millisecond, 0.6},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s, err := NewSource([]string{src})
				must(t, err)
				a, b := relayed(1, c.path, false)
				done := make(chan error, 1)
				t0 := time.Now()
				go func() {
					_, _, err := s.ServeContext(t.Context(), a, Serving{})
					_ = a.Close()
					done <- err
				}()
				var st Stages
				var wrote int64
				ans, err := ReceiveFrom(t.Context(), one{b}, Receiving{Dir: t.TempDir(),
					Stages: func(s Stages) { st = s },
					slowWrite: func(n int) {
						nap(time.Duration(n) * time.Second / time.Duration(c.disk))
						if before := wrote; c.stop > 0 && (before+int64(n))/(8*mib) > before/(8*mib) {
							nap(c.stop)
						}
						wrote += int64(n)
					},
					slowSync: func() { nap(c.sync) }})
				took := time.Since(t0)
				if serr := <-done; err != nil || serr != nil || !ans.OK {
					t.Fatalf("receiver %+v, %v; sender %v", ans, err, serr)
				}
				mean := float64(c.disk) // the disk's rate with its stops
				if c.stop > 0 {
					mean = 8 * mib / (8*mib/float64(c.disk) + c.stop.Seconds())
				}
				limit := min(float64(c.path), mean)
				rate := size / took.Seconds()
				t.Logf("%.1f MiB/s of %.1f MiB/s (%.2f) in %v: %v", rate/mib, limit/mib, rate/limit, took.Round(time.Millisecond), st)
				if rate < c.floor*limit {
					t.Errorf("%.1f MiB/s: under %.1f of the slower of the path and the disk (%.1f MiB/s)", rate/mib, c.floor, limit/mib)
				}
			})
		})
	}
}
