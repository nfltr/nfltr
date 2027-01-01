// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/send/xfer/verified"
)

// slowChecks is a keeper of one file whose chunks chunk checks, and which
// can write none.
type slowChecks struct {
	keeper
	chunk func(p []byte, off int64) bool
}

var errDisk = errors.New("the disk")

func (k *slowChecks) open(int, bool) (chunkFile, error) { return k, nil }
func (k *slowChecks) tree([]byte, int) error            { return nil }
func (k *slowChecks) write([]byte, int64) error         { return errDisk }
func (k *slowChecks) close() error                      { return nil }
func (k *slowChecks) end() error                        { return nil }
func (k *slowChecks) checker() func([]byte, int64) bool { return k.chunk }

// TestCutWaitsForItsChecks: a session that ends with chunks still being
// checked returns after them, for the receive then closes what they read.
func TestCutWaitsForItsChecks(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const n = 4
		var began, ended atomic.Int64
		k := &slowChecks{chunk: func(_ []byte, off int64) bool {
			began.Add(1)
			if off > 0 {
				time.Sleep(time.Second)
			} else {
				time.Sleep(time.Millisecond) // the others are read by then
			}
			ended.Add(1)
			return true
		}}
		r := &receiver{m: Manifest{Entries: []Entry{{Path: "f", Size: n * maxData}}}, keep: k}
		a, b := net.Pipe()
		go func() {
			c := newConn(a)
			_ = c.writeJSON(frameStart, start{})
			_ = c.write(frameTree, make([]byte, verified.OutboardSize(n*maxData)))
			for range n {
				_ = c.write(frameData, make([]byte, maxData))
			}
			_ = c.flush()
		}()
		err := r.readSet(&sess{s: one{b}, c: newConn(b)}, func(int64) {})
		if !errors.Is(err, errDisk) || began.Load() < 2 || ended.Load() != began.Load() {
			t.Errorf("the session ended (%v) with %d of %d checks done", err, ended.Load(), began.Load())
		}
		_ = b.Close()
		_ = a.Close()
	})
}
