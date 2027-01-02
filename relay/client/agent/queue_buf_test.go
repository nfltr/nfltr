// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"io"
	"math/rand/v2"
	"testing"
)

// TestPipeBufIsAFIFO: what comes out is what went in, in order, over many
// turns of the array, and an empty pipeBuf holds no array.
func TestPipeBufIsAFIFO(t *testing.T) {
	t.Parallel()
	rnd := rand.New(rand.NewPCG(1, 2))
	var q pipeBuf
	var want []byte
	next := byte(0)
	for range 20000 {
		p := make([]byte, rnd.IntN(queuePipeWindow+100))
		if rnd.IntN(2) == 0 {
			for i := range p {
				p[i] = next + byte(i%251)
			}
			k := q.push(p)
			if k != min(len(p), queuePipeWindow-len(want)) {
				t.Fatalf("push of %d on %d took %d", len(p), len(want), k)
			}
			want = append(want, p[:k]...)
			next++
		} else {
			k := q.pop(p)
			if k != min(len(p), len(want)) || !bytes.Equal(p[:k], want[:k]) {
				t.Fatalf("pop of %d on %d gave %d bytes, or others than were pushed", len(p), len(want), k)
			}
			want = want[k:]
		}
		if q.n != len(want) || (q.b != nil) != (q.n > 0) {
			t.Fatalf("holds %d bytes (an array: %v), want %d", q.n, q.b != nil, len(want))
		}
	}
}

// BenchmarkQueueConn passes 256 KiB writes, a share's chunk, through a
// QueueConn to a reader of 32 KiB at a time (peerlink.Join's copy).
func BenchmarkQueueConn(b *testing.B) {
	user, agentEnd := newQueuePipe()
	p := make([]byte, 256<<10)
	b.SetBytes(int64(len(p)))
	b.ReportAllocs()
	done := make(chan int64)
	go func() {
		n, _ := io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{agentEnd}, make([]byte, 32<<10))
		done <- n
	}()
	for b.Loop() {
		if _, err := user.Write(p); err != nil {
			b.Fatal(err)
		}
	}
	_ = user.CloseWrite()
	if n := <-done; n != int64(b.N)*int64(len(p)) {
		b.Fatalf("read %d bytes of %d", n, int64(b.N)*int64(len(p)))
	}
	_ = user.Close()
	_ = agentEnd.Close()
}

// TestQueueConnAllocatesNoBytesPerByte: a transfer through a QueueConn
// makes garbage for its wake-ups only, not for its bytes. The bound is half
// of them: under the race detector sync.Pool drops one buffer in four.
func TestQueueConnAllocatesNoBytesPerByte(t *testing.T) {
	//serial: testing.Benchmark counts the whole process's allocations
	if r := testing.Benchmark(BenchmarkQueueConn); r.N == 0 || r.AllocedBytesPerOp() > 256<<10/2 {
		t.Errorf("%d bytes allocated per 256 KiB written (%d runs)", r.AllocedBytesPerOp(), r.N)
	}
}
