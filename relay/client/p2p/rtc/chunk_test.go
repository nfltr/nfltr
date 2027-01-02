// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package rtc

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

func TestChunkWriterBackPressure(t *testing.T) {
	const chunk, high = 1000, 10000
	var queued atomic.Int64
	var peak int64
	low := make(chan struct{}, 1)
	done := make(chan struct{})
	defer close(done)
	go func() { // the network drains the queue and signals low water
		for {
			select {
			case <-done:
				return
			case <-time.After(time.Millisecond):
			}
			if q := queued.Load(); q > 0 {
				queued.Add(-min(q, 3000))
				select {
				case low <- struct{}{}:
				default:
				}
			}
		}
	}()
	var sent bytes.Buffer
	w := &ChunkWriter{
		Send: func(b []byte) error {
			if len(b) > chunk {
				t.Errorf("message of %d bytes, chunk is %d", len(b), chunk)
			}
			sent.Write(b)
			if q := queued.Add(int64(len(b))); q > peak {
				peak = q
			}
			return nil
		},
		Buffered: func() uint64 { return uint64(queued.Load()) },
		Low:      low,
		Done:     make(chan struct{}),
		Chunk:    chunk,
		High:     high,
	}
	data := make([]byte, 500_000)
	_, _ = rand.Read(data)
	if n, err := w.Write(data); err != nil || n != len(data) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if !bytes.Equal(sent.Bytes(), data) {
		t.Fatal("chunks do not reassemble the input")
	}
	if peak > high+chunk {
		t.Fatalf("queue peaked at %d bytes, bound is %d", peak, high+chunk)
	}
	close(w.Done)
	queued.Store(high + 1)
	if _, err := w.Write([]byte("x")); err == nil {
		t.Fatal("a write on a closed conn must fail, not wait")
	}
}

// TestChunkWriterStalls: a queue that sits above high without moving (the
// browser stopped sending on an open channel) fails the write with
// ErrStalled after Stall; with Stall 0 the writer keeps waiting.
func TestChunkWriterStalls(t *testing.T) {
	for _, stall := range []time.Duration{100 * time.Millisecond, 0} {
		done := make(chan struct{})
		w := &ChunkWriter{
			Send:     func([]byte) error { t.Error("sent past a full queue"); return nil },
			Buffered: func() uint64 { return 20000 },
			Low:      make(chan struct{}),
			Done:     done,
			Chunk:    1000,
			High:     10000,
			Stall:    stall,
		}
		if stall == 0 {
			time.AfterFunc(2500*time.Millisecond, func() { close(done) })
		}
		t0 := time.Now()
		n, err := w.Write(make([]byte, 5000))
		want := ErrStalled
		if stall == 0 {
			want = net.ErrClosed
		}
		if n != 0 || !errors.Is(err, want) {
			t.Fatalf("stall %v: wrote %d, %v; want 0, %v", stall, n, err, want)
		}
		t.Logf("stall %v: %v after %v", stall, err, time.Since(t0).Round(time.Millisecond))
	}
}

// TestChunkWriterTrickleIsAStall: a receiver whose window is shut with
// holes in it takes one retransmitted DATA chunk (about 1200 bytes) per
// T3-rtx timeout (RTO.Min 1 s): the queue just above High creeps below
// it, a chunk goes and lifts it again, never unmoved for Stall
// (TestStallHandsOffToAnotherStream hung 30 s on a loaded CI so). Less
// than a Chunk drained in Stall is a stall.
func TestChunkWriterTrickleIsAStall(t *testing.T) {
	const chunk, high = 32 << 10, 4 << 20
	var queued atomic.Int64
	queued.Store(high + 1024)
	done := make(chan struct{})
	stop := make(chan struct{})
	defer close(stop)
	go func() { // a hole repaired per timeout, a bit under Stall apart
		for {
			select {
			case <-stop:
				return
			case <-time.After(900 * time.Millisecond):
			}
			queued.Add(-1200)
		}
	}()
	w := &ChunkWriter{
		Send:     func(b []byte) error { queued.Add(int64(len(b))); return nil },
		Buffered: func() uint64 { return uint64(queued.Load()) },
		Low:      make(chan struct{}),
		Done:     done,
		Chunk:    chunk,
		High:     high,
		Stall:    time.Second,
	}
	time.AfterFunc(6*time.Second, func() { close(done) })
	t0 := time.Now()
	_, err := w.Write(make([]byte, 64*chunk))
	if !errors.Is(err, ErrStalled) {
		t.Fatalf("a trickling queue: %v after %v, want ErrStalled", err, time.Since(t0).Round(time.Millisecond))
	}
}

// TestChunkWriterWatchCutsAStuckQueueBelowHigh: a queue that sits above 0
// without moving closes the channel after Stall even below High and with
// no Write waiting (a sender waiting for acknowledgements, a receiver's
// acknowledgements stuck: Firefox to Firefox under load hung 60 s, both
// pages waiting, no direct-lost); an empty or moving queue never does.
func TestChunkWriterWatchCutsAStuckQueueBelowHigh(t *testing.T) {
	for _, c := range []struct {
		name string
		q    func(i int) uint64
		cut  bool
	}{
		{"stuck below high", func(int) uint64 { return 500 }, true},
		{"empty", func(int) uint64 { return 0 }, false},
		{"moving", func(i int) uint64 { return uint64(500 + i) }, false},
	} {
		var mu sync.Mutex
		i := 0
		done := make(chan struct{})
		w := &ChunkWriter{
			Buffered: func() uint64 { mu.Lock(); defer mu.Unlock(); i++; return c.q(i) },
			Done:     done,
			High:     10000,
		}
		cut := make(chan struct{})
		go w.watch(200*time.Millisecond, func() bool { return true }, func() { close(cut) })
		select {
		case <-cut:
			if !c.cut {
				t.Errorf("%s: cut", c.name)
			}
		case <-stalltest.After(time.Second):
			if c.cut {
				t.Errorf("%s: not cut after 1 s (Stall 200 ms)", c.name)
			}
		}
		close(done)
	}
}
