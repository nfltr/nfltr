// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package dgram

import (
	"bytes"
	"io"
	"net"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"unsafe"
)

// floodStream is a hostile client's stream: it sends in, then stays open
// and silent; it never reads what the agent writes (no credit).
type floodStream struct {
	in   *bytes.Reader
	done chan struct{}
	once *sync.Once
}

func (s floodStream) Read(p []byte) (int, error) {
	if n, _ := s.in.Read(p); n > 0 {
		return n, nil
	}
	<-s.done
	return 0, net.ErrClosed
}
func (s floodStream) Write([]byte) (int, error) { <-s.done; return 0, net.ErrClosed }
func (s floodStream) Close() error              { s.once.Do(func() { close(s.done) }); return nil }

var _ io.ReadWriteCloser = floodStream{}

// A client that sends opens the agent refuses (an id already used: 3 bytes
// each) and never reads holds a bounded queue of answers at the agent
// (answersFull), as a flow's datagrams are held to QueueLen
// (TestDatagramAssocMemoryBound).
func TestHostileAgentControlQueueIsBounded(t *testing.T) {
	t.Parallel()
	const opens = 1 << 20
	synctest.Test(t, func(t *testing.T) {
		wire := appendFrame(nil, frame{typ: frameOpen, id: 1})
		one := appendFrame(nil, frame{typ: frameOpen, id: 1}) // id 1 again: refused (R)
		for range opens {
			wire = append(wire, one...)
		}
		sent := len(wire)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		to, _ := echo(0)
		s := NewServer(floodStream{bytes.NewReader(wire), make(chan struct{}), new(sync.Once)}, Config{}, to)
		defer func() { _ = s.Close(); <-s.a.sent }()
		synctest.Wait() // the reader took every frame; the sender waits in Write
		runtime.GC()
		runtime.ReadMemStats(&after)
		s.a.mu.Lock()
		queued := len(s.a.out)
		s.a.mu.Unlock()
		// What an honest association can owe at once: an answer per flow
		// and a close per flow.
		bound := 2 * s.a.cfg.MaxFlows
		t.Logf("client sent %d bytes; agent queues %d control frames (%d bytes of queue, heap grew %d bytes); refused=%d",
			sent, queued, queued*int(unsafe.Sizeof(outFrame{})), int64(after.HeapAlloc)-int64(before.HeapAlloc), s.Stats().Refused)
		if queued > bound {
			t.Fatalf("the agent queues %d answers (%d bytes) for %d bytes from a client that reads nothing; want at most %d",
				queued, queued*int(unsafe.Sizeof(outFrame{})), sent, bound)
		}
	})
}

// A client that reads its answers gets one for each open, however many it
// makes over the association's life.
func TestDatagramAnswersAreCountedWhileTheyWait(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		to, _ := echo(1)
		c, _ := pair(t, Config{}, Config{MaxFlows: 1}, to)
		first, _, _ := recvFlow(c)
		first.Send([]byte("x"))
		synctest.Wait()
		for i := range 3 * minAnswers {
			f, _, closed := recvFlow(c)
			f.Send([]byte("x"))
			synctest.Wait()
			select {
			case r := <-closed:
				if r != ReasonFull {
					t.Fatalf("open %d: %v, want refused full", i, r)
				}
			default:
				t.Fatalf("open %d got no answer", i)
			}
		}
	})
}

// An agent with a small table still answers a burst of opens past it, up
// to minAnswers, while the client reads nothing.
func TestDatagramSmallTableAnswersABurst(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const flows = 2
		to, _ := echo(0)
		r := newRawAgent(t, Config{MaxFlows: flows}, to)
		r.send(t, frame{typ: frameOpen, id: 1})
		synctest.Wait() // the sender took the first answer and waits in Write: the rest stay queued
		var burst []frame
		for i := range uint64(minAnswers) {
			burst = append(burst, frame{typ: frameOpen, id: 2 + i})
		}
		r.send(t, burst...)
		synctest.Wait() // the reader took every open
		r.s.a.mu.Lock()
		waiting := r.s.a.control
		r.s.a.mu.Unlock()
		if waiting != minAnswers {
			t.Fatalf("%d answers wait for %d opens; want one each", waiting, minAnswers)
		}
		for id := uint64(1); id <= 1+minAnswers; id++ {
			want := frame{typ: frameAccept, id: id}
			if id > flows {
				want.typ, want.reason = frameRefuse, ReasonFull
			}
			if f := r.next(t); f.typ != want.typ || f.id != want.id || f.reason != want.reason {
				t.Fatalf("got %+v, want %+v", f, want)
			}
		}
	})
}
