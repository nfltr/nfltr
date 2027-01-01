// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/nfnet"
	qsim "github.com/nfltr/quic-go/testutils/simnet"
)

// counted is a stdin of n zero bytes that counts what was read of it.
type counted struct{ n, read atomic.Int64 }

func (c *counted) Read(p []byte) (int, error) {
	left := c.n.Load() - c.read.Load()
	if left <= 0 {
		return 0, io.EOF
	}
	k := min(int64(len(p)), left)
	clear(p[:k])
	c.read.Add(k)
	return int(k), nil
}

// gated is a stdout whose writes wait for open to close.
type gated struct {
	open chan struct{}
	got  atomic.Int64
}

func (g *gated) Write(p []byte) (int, error) {
	<-g.open
	g.got.Add(int64(len(p)))
	return len(p), nil
}

func (g *gated) Close() error { return nil }

// TestMemoryBoundedPerDirection backs "memory does not grow with the
// stream: one 32 KiB buffer per direction, and a write waits for the
// session's credit" (README "Operating notes", docs/design.md "Buffer
// bounds"): with the receiver's stdout stalled, the sender reads no more
// of a 128 MiB stdin than the session's credit and the copy buffers hold,
// the heap does not grow with it, and every byte arrives once the stdout
// takes again.
func TestMemoryBoundedPerDirection(t *testing.T) {
	//serial: measures the process's heap, which parallel tests would grow (its paths one after the other too)
	// Measured 2026-11-26: relayed 7 MiB read, heap +10 MiB; direct (QUIC
	// windows) 24 MiB read, heap +49 MiB. Neither depends on total.
	const total, readBound, heapBound = 128 << 20, 32 << 20, 64 << 20
	for _, p := range paths {
		t.Run(p.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tn := testRelay(t)
				in := new(counted)
				in.n.Store(total)
				addr, lc := startListen(t, t.Context(), tn, p, in, newOut())
				tg, err := nfnet.ParseTarget(addr)
				if err != nil {
					t.Fatal(err)
				}
				var base runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&base)
				g := &gated{open: make(chan struct{})}
				dc := make(chan int, 1)
				go func() {
					dc <- dial(tn.on(t.Context()), dialCfg(tn), tg, p.direct, stdio{bytes.NewReader(nil), g, os.Stderr})
				}()
				for open := time.Now().Add(60 * time.Second); in.read.Load() == 0; time.Sleep(10 * time.Millisecond) { // the session open
					if time.Now().After(open) {
						t.Fatal("the sender read nothing: no session opened")
					}
				}
				// A sender that buffers its stdin reads past readBound within this
				// window; one held by credit stops below it.
				for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
					if n := in.read.Load(); n > readBound {
						t.Fatalf("read %d MiB of stdin with the receiver's stdout stalled, want at most %d MiB", n>>20, readBound>>20)
					}
				}
				// The sender holds the bytes it sent until the receiver's ACKs
				// come back, a third copy beside the receiver's and its own
				// buffer that a starved machine keeps for a while (CI c895f95:
				// heap +67 MiB): the bound is on the heap once that settles.
				var now runtime.MemStats
				first := int64(-1)
				for end := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
					runtime.GC()
					runtime.ReadMemStats(&now)
					grew := int64(now.HeapAlloc) - int64(base.HeapAlloc)
					if first < 0 {
						first = grew
					}
					if grew <= heapBound {
						if first != grew {
							t.Logf("heap +%d KiB at first, +%d KiB once settled", first>>10, grew>>10)
						}
						break
					}
					if time.Now().After(end) {
						t.Fatalf("heap grew %d MiB with the receiver's stdout stalled, want at most %d MiB", grew>>20, heapBound>>20)
					}
				}
				t.Logf("stalled: read %d KiB of stdin, heap %+d KiB", in.read.Load()>>10, (int64(now.HeapAlloc)-int64(base.HeapAlloc))>>10)
				close(g.open)
				wait(t, "dial", dc, 0)
				wait(t, "listen", lc, 0)
				if got := g.got.Load(); got != total {
					t.Fatalf("dial's stdout got %d bytes, want %d", got, total)
				}
			})
		})
	}
}

// ratedRouter delivers each datagram delay after its turn on a link of
// bps bits a second (one queue per sender, no loss).
type ratedRouter struct {
	mu    sync.Mutex
	bps   float64
	delay time.Duration
	next  map[string]time.Time
	nodes map[string]qsim.PacketReceiver
}

func (r *ratedRouter) AddNode(a net.Addr, rcv qsim.PacketReceiver) {
	r.mu.Lock()
	r.nodes[a.String()] = rcv
	r.mu.Unlock()
}

func (r *ratedRouter) SendPacket(p qsim.Packet) error {
	r.mu.Lock()
	now := time.Now()
	at := r.next[p.From.String()]
	if at.Before(now) {
		at = now
	}
	at = at.Add(time.Duration(float64(len(p.Data)) * 8 / r.bps * float64(time.Second)))
	r.next[p.From.String()] = at
	rcv := r.nodes[p.To.String()]
	r.mu.Unlock()
	if rcv != nil {
		time.AfterFunc(at.Sub(now)+r.delay, func() { rcv.RecvPacket(p) })
	}
	return nil
}

// TestMemoryBoundedWhileFlowing backs "an end that sends on a fast direct
// path holds what its peer has not acknowledged, up to the session's
// window" (README "Operating notes"): with 256 MiB flowing each way at
// 1 Gbit/s and 150 ms, both stdouts taking at once, the live heap of the
// two ends stays under a bound that does not depend on the stream.
func TestMemoryBoundedWhileFlowing(t *testing.T) {
	//serial: measures the process's heap, which parallel tests would grow
	// Measured 2026-12-23, both ends in this process: +230 MiB at 200 MiB
	// each way, +257 MiB at 1 GiB: four 64 MiB rings of unacknowledged
	// bytes (pathswitch's window at its most, two for each sending end)
	// and QUIC's frames. With the window held at 32 MiB: +185 MiB at the
	// same rate; at 16 MiB: +90 MiB and 40 % slower.
	const total, heapBound = 256 << 20, 384 << 20
	synctest.Test(t, func(t *testing.T) {
		tn := testRelay(t)
		tn.n.Router = &ratedRouter{bps: 1e9, delay: 75 * time.Millisecond, next: map[string]time.Time{}, nodes: map[string]qsim.PacketReceiver{}}
		p := paths[0] // direct
		inL, inD := new(counted), new(counted)
		inL.n.Store(total)
		inD.n.Store(total)
		gl, gd := &gated{open: make(chan struct{})}, &gated{open: make(chan struct{})}
		close(gl.open)
		close(gd.open)
		lr, lw := io.Pipe()
		lc, dc := make(chan int, 1), make(chan int, 1)
		go func() {
			lc <- listen(tn.on(t.Context()), listenCfg(tn, p.anon), nfnet.DirectOn, p.anon, stdio{inL, gl, lw})
			_ = lw.Close()
		}()
		addr := readAddr(t, lr)
		go func() { _, _ = io.Copy(io.Discard, lr) }()
		tg, err := nfnet.ParseTarget(addr)
		if err != nil {
			t.Fatal(err)
		}
		var base runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&base)
		go func() {
			dc <- dial(tn.on(t.Context()), dialCfg(tn), tg, p.direct, stdio{inD, gd, os.Stderr})
		}()
		var peak int64
		stop, sampled := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(sampled)
			for {
				select {
				case <-stop:
					return
				case <-time.After(250 * time.Millisecond):
				}
				var now runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&now)
				peak = max(peak, int64(now.HeapAlloc)-int64(base.HeapAlloc))
			}
		}()
		wait(t, "dial", dc, 0)
		wait(t, "listen", lc, 0)
		close(stop)
		<-sampled
		if gl.got.Load() != total || gd.got.Load() != total {
			t.Fatalf("stdouts got %d and %d bytes, want %d each", gl.got.Load(), gd.got.Load(), total)
		}
		t.Logf("flowing: the live heap peaked at +%d MiB", peak>>20)
		if peak > heapBound {
			t.Fatalf("the live heap peaked at +%d MiB with %d MiB flowing each way, want at most %d MiB", peak>>20, total>>20, heapBound>>20)
		}
	})
}
