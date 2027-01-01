// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// shaper is a path's one-way delay at the packet layer, netem's delay
// without jitter (tc-netem(8)): each datagram is held d from the moment
// it was written or arrived, then passed on in the order it came; none is
// dropped, reordered or merged (a timer per datagram, as before, could
// reorder them and fake loss). The queue has no bound (no bandwidth
// limit). d may change while the path runs: a datagram never overtakes an
// earlier one.
type shaper struct{ d atomic.Int64 }

func newShaper(d time.Duration) *shaper {
	s := &shaper{}
	s.d.Store(int64(d))
	return s
}

func (s *shaper) delay() time.Duration { return time.Duration(s.d.Load()) }

// ramp raises the delay to d by 100 ms every 150 ms: a carrier comes up
// on the short path (the QUIC dial's bound), then the path grows long.
func (s *shaper) ramp(d time.Duration) {
	for cur := s.delay(); cur < d; {
		cur = min(cur+100*time.Millisecond, d)
		s.d.Store(int64(cur))
		sleepIn(150 * time.Millisecond)
	}
}

// wrap delays both directions of pc by s's delay.
func (s *shaper) wrap(pc net.PacketConn) net.PacketConn {
	p := &shapedPC{PacketConn: pc, s: s, out: newFIFO(), in: newFIFO(), recv: make(chan dgram, 1024)}
	go p.out.run(func(d dgram) { _, _ = pc.WriteTo(d.b, d.addr) })
	go p.in.run(func(d dgram) {
		select {
		case p.recv <- d:
		case <-p.in.done:
		}
	})
	go p.readLoop()
	return p
}

type dgram struct {
	b    []byte
	addr net.Addr
	due  time.Time
}

// fifo passes each datagram to its sink at its due time, in order.
type fifo struct {
	mu   sync.Mutex
	q    []dgram
	last time.Time
	wake chan struct{}
	done chan struct{}
	once sync.Once
}

func newFIFO() *fifo { return &fifo{wake: make(chan struct{}, 1), done: make(chan struct{})} }

func (f *fifo) push(b []byte, addr net.Addr, d time.Duration) {
	f.mu.Lock()
	due := time.Now().Add(d)
	if due.Before(f.last) { // a shorter delay never overtakes
		due = f.last
	}
	f.last = due
	f.q = append(f.q, dgram{b: b, addr: addr, due: due})
	f.mu.Unlock()
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

func (f *fifo) close() { f.once.Do(func() { close(f.done) }) }

func (f *fifo) run(sink func(dgram)) {
	for {
		f.mu.Lock()
		var due time.Time
		ok := len(f.q) > 0
		if ok {
			due = f.q[0].due
		}
		f.mu.Unlock()
		if !ok {
			select {
			case <-f.wake:
				continue
			case <-f.done:
				return
			}
		}
		if w := time.Until(due); w > 0 {
			ctx, cancel := context.WithTimeout(context.Background(), w)
			select {
			case <-ctx.Done():
				cancel()
			case <-f.done:
				cancel()
				return
			}
		}
		f.mu.Lock()
		d := f.q[0]
		f.q = f.q[1:]
		f.mu.Unlock()
		sink(d)
	}
}

type shapedPC struct {
	net.PacketConn
	s       *shaper
	out, in *fifo
	recv    chan dgram
}

func (p *shapedPC) WriteTo(b []byte, addr net.Addr) (int, error) {
	p.out.push(append([]byte(nil), b...), addr, p.s.delay())
	return len(b), nil
}

// readLoop reads pc and queues each datagram for ReadFrom.
func (p *shapedPC) readLoop() {
	buf := make([]byte, 64<<10)
	for {
		n, addr, err := p.PacketConn.ReadFrom(buf)
		if err != nil {
			p.in.close()
			p.out.close()
			return
		}
		p.in.push(append([]byte(nil), buf[:n]...), addr, p.s.delay())
	}
}

func (p *shapedPC) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case d := <-p.recv:
		return copy(b, d.b), d.addr, nil
	case <-p.in.done:
		return 0, nil, net.ErrClosed
	}
}

func (p *shapedPC) Close() error {
	err := p.PacketConn.Close()
	p.in.close()
	p.out.close()
	return err
}
