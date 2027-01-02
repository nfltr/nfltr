// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonrelaytest

import (
	"context"
	"fmt"
	"math/rand/v2" // nosemgrep: math-random-used -- a seeded fault schedule a test replays, not a secret
	"net"
	"net/http"
	"sync"
	"time"

	qsimnet "github.com/nfltr/quic-go/testutils/simnet"

	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

// Lossy is a middlebox for every party's carrier to a relay on a Net
// (HTTPClient's connections): each direction's bytes go as 1400-byte segments, each Delay
// after it was written; a lost one (Loss) is retransmitted after an RTO
// that doubles while the losses run on (200 ms to 3.2 s), holding the
// bytes behind it, as TCP does; a Blackout holds everything until it
// ends. Make
// it inside the bubble; Stop ends it (a test's cleanup).
type Lossy struct {
	mu        sync.Mutex
	rng       *rand.Rand
	loss      float64
	delay     time.Duration
	rate      int64 // bytes a second each direction of a carrier carries; 0: no limit
	buffer    int   // bytes each direction of a carrier holds before a write waits; 0: no limit
	downUntil time.Time
	up        chan struct{} // closed when the blackout ends
	segs      int
	lost      int
	conns     []*lossyConn
	stopped   bool
	stop      chan struct{}  // closed by Stop
	route     func() float64 // SetRoutes' (nil: every carrier loses loss)
}

func (b *Lossy) stopLocked() chan struct{} {
	if b.stop == nil {
		b.stop = make(chan struct{})
	}
	return b.stop
}

// stopc is closed by Stop; held under b.mu.
func (b *Lossy) stopc() <-chan struct{} { return b.stopLocked() }

// NewLossy is a Lossy with segment loss loss and one-way delay delay,
// its losses drawn from seed.
func NewLossy(seed uint64, loss float64, delay time.Duration) *Lossy {
	return &Lossy{rng: rand.New(rand.NewPCG(seed, 0x4d)), loss: loss, delay: delay} // #nosec G404 -- a seeded test schedule
}

// SetLoss changes the share of segments lost from now on.
func (b *Lossy) SetLoss(loss float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.loss = loss
}

// SetRoutes has each carrier dialled from now on lose what route says, asked
// once as it is dialled, for its life and both ways: a network that sends
// each connection one of several ways. nil: none.
func (b *Lossy) SetRoutes(route func() float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.route = route
}

// SetRate limits each direction of every carrier to rate bytes a second
// (a relay slower than a direct path); 0: no limit.
func (b *Lossy) SetRate(rate int64) {
	b.mu.Lock()
	b.rate = rate
	b.mu.Unlock()
}

// SetDelay changes the one-way delay of what is written from now on.
func (b *Lossy) SetDelay(delay time.Duration) {
	b.mu.Lock()
	b.delay = delay
	b.mu.Unlock()
}

// SetBuffer bounds what each direction of every carrier holds, sent and not
// yet delivered: a write waits while n bytes or more are on their way, as on
// a socket whose buffers are full (0: a write never waits).
func (b *Lossy) SetBuffer(n int) {
	b.mu.Lock()
	b.buffer = n
	b.mu.Unlock()
}

// HTTPClient is an HTTP client whose connections are n's through b: a
// party's to its relay.
func (b *Lossy) HTTPClient(n *memnettest.Net) *http.Client {
	return &http.Client{Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) { return n.DialVia(ctx, addr, b.wrap) }}}
}

func (b *Lossy) wrap(cli, srv net.Conn) (net.Conn, net.Conn) {
	b.mu.Lock()
	route := b.route
	b.mu.Unlock()
	c, s := b.conn(cli), b.conn(srv)
	if route != nil {
		c.routed, s.routed = true, true
		c.loss = route()
		s.loss = c.loss
	}
	return c, s
}

// Stop ends every carrier at once, its bytes in flight lost, and waits
// for their pumps (the run is over). A second Stop does nothing.
func (b *Lossy) Stop() {
	b.mu.Lock()
	if b.stopped {
		b.mu.Unlock()
		return
	}
	b.stopped = true
	cs := b.conns
	stop := b.stopLocked()
	b.mu.Unlock()
	close(stop)
	for _, c := range cs {
		close(c.stop)
		_ = c.Conn.Close()
		<-c.closed
	}
}

// Cut ends every carrier open now at once, both ways, its bytes in
// flight lost: a relay process that dies resets its connections.
// Carriers dialled after it pass as before.
func (b *Lossy) Cut() {
	b.mu.Lock()
	cs := b.conns
	b.conns = nil
	b.mu.Unlock()
	for _, c := range cs {
		close(c.stop)
		_ = c.Conn.Close()
		<-c.closed
	}
}

// Blackout holds every carrier's bytes for d, from now.
func (b *Lossy) Blackout(d time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.downUntil = time.Now().Add(d)
	up := make(chan struct{})
	b.up = up
	stop := b.stopc()
	go func() {
		c, cancel := context.WithTimeout(context.Background(), d)
		defer cancel()
		select {
		case <-c.Done():
		case <-stop:
		}
		close(up)
	}()
}

// Stats sums up what b did.
func (b *Lossy) Stats() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return fmt.Sprintf("%d carrier ends, %d segments, %d lost", len(b.conns), b.segs, b.lost)
}

// lossyConn is one end's writes through the box: Write queues, a pump
// delivers each segment to the inner end at its time.
type lossyConn struct {
	net.Conn
	b       *Lossy
	mu      sync.Mutex
	q       []lossySeg
	held    int           // q's bytes
	room    chan struct{} // signalled as q shrinks or c closes (SetBuffer)
	last    time.Time     // the latest segment's delivery
	rto     time.Duration
	wake    chan struct{}
	closing bool
	stop    chan struct{} // the box stopped: drop the queue
	closed  chan struct{} // the pump returned
	routed  bool          // it loses loss, not b's (SetRoutes)
	loss    float64
}

type lossySeg struct {
	at time.Time
	b  []byte
}

func (b *Lossy) conn(in net.Conn) *lossyConn {
	c := &lossyConn{Conn: in, b: b, wake: make(chan struct{}, 1), room: make(chan struct{}, 1), stop: make(chan struct{}), closed: make(chan struct{})}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopped { // a dial after the run: dead at once
		close(c.stop)
		_ = in.Close()
		close(c.closed)
		return c
	}
	b.conns = append(b.conns, c)
	go c.pump()
	return c
}

func (c *lossyConn) Write(p []byte) (int, error) {
	c.b.mu.Lock()
	limit := c.b.buffer
	c.b.mu.Unlock()
	for limit > 0 {
		c.mu.Lock()
		free := c.held < limit || c.closing
		c.mu.Unlock()
		if free {
			break
		}
		select {
		case <-c.room:
		case <-c.stop:
			return 0, net.ErrClosed
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing {
		return 0, net.ErrClosed
	}
	now := time.Now()
	for off := 0; off < len(p); off += 1400 {
		seg := append([]byte(nil), p[off:min(off+1400, len(p))]...)
		at := now.Add(c.b.delay)
		c.b.mu.Lock()
		if c.b.rate > 0 { // the segment leaves after the ones before it
			at = maxTime(at, c.last.Add(time.Duration(int64(len(seg))*int64(time.Second)/c.b.rate)))
		}
		c.b.segs++
		loss := c.b.loss
		if c.routed {
			loss = c.loss
		}
		if loss > 0 && c.b.rng.Float64() < loss {
			c.b.lost++
			c.rto = min(max(2*c.rto, 200*time.Millisecond), 3200*time.Millisecond)
			at = at.Add(c.rto)
		} else {
			c.rto = 0
		}
		c.b.mu.Unlock()
		if at.Before(c.last) { // in order: a segment waits for the ones before it
			at = c.last
		}
		c.last = at
		c.q = append(c.q, lossySeg{at, seg})
		c.held += len(seg)
	}
	select {
	case c.wake <- struct{}{}:
	default:
	}
	return len(p), nil
}

// pump delivers c's segments at their times (after any blackout), then,
// once c is closing and its queue is empty, closes the inner end; it
// returns at once when the box stops.
func (c *lossyConn) pump() {
	defer close(c.closed)
	for {
		c.mu.Lock()
		if len(c.q) == 0 && c.closing {
			c.mu.Unlock()
			_ = c.Conn.Close()
			return
		}
		var at time.Time
		pending := len(c.q) > 0
		if pending {
			at = c.q[0].at
		}
		c.mu.Unlock()
		c.b.mu.Lock()
		up, down := c.b.up, time.Now().Before(c.b.downUntil)
		c.b.mu.Unlock()
		var ready <-chan struct{}
		switch {
		case !pending:
			ready = c.wake
		case down:
			ready = up
		case time.Until(at) > 0:
			if !c.sleep(at) {
				return
			}
			continue
		}
		if ready != nil {
			select {
			case <-ready:
			case <-c.stop:
				return
			}
			continue
		}
		c.mu.Lock()
		s := c.q[0]
		c.q = c.q[1:]
		c.held -= len(s.b)
		c.mu.Unlock()
		c.roomy()
		if _, err := c.Conn.Write(s.b); err != nil {
			c.mu.Lock()
			c.q, c.held, c.closing = nil, 0, true
			c.mu.Unlock()
			c.roomy()
		}
	}
}

// roomy wakes a write that waits for room.
func (c *lossyConn) roomy() {
	select {
	case c.room <- struct{}{}:
	default:
	}
}

// sleep waits until at on the bubble's clock; false: the box stopped.
func (c *lossyConn) sleep(at time.Time) bool {
	tc, cancel := context.WithDeadline(context.Background(), at)
	defer cancel()
	select {
	case <-tc.Done():
		return true
	case <-c.stop:
		return false
	}
}

// Close is TCP's: the bytes written go out first, then the end closes;
// a read waiting on it ends at once.
func (c *lossyConn) Close() error {
	c.mu.Lock()
	already := c.closing
	c.closing = true
	c.mu.Unlock()
	c.roomy()
	if !already {
		_ = c.Conn.SetReadDeadline(time.Unix(1, 0))
		select {
		case c.wake <- struct{}{}:
		default:
		}
	}
	return nil
}
func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// LossRouter is a quic-go simnet Router (Net.Router: relaychain's QUIC
// legs) that loses Loss of the datagrams, seeded, delivers the rest
// Delay after they were sent. Set it before the first ListenUDP, inside
// the bubble.
type LossRouter struct {
	mu    sync.Mutex
	rng   *rand.Rand
	loss  float64
	delay time.Duration
	nodes map[string]qsimnet.PacketReceiver
	// rate, jitter, free: SetRate's; free is when each destination's
	// link is free again
	rate   int64
	jitter float64
	free   map[string]time.Time
	// drop: SetDrop's (nil: none)
	drop func(qsimnet.Packet) bool
}

// rateQueue is how long a datagram may wait behind others on a rated
// link before it is dropped (a router's tail drop).
const rateQueue = 500 * time.Millisecond

// SetRate limits each destination to rate bytes a second (0: no limit):
// a datagram waits behind the ones before it, its time on the link
// varied by up to jitter either way (0.2: +-20%), and is dropped when it
// would wait over half a second (a router's tail drop). Set it inside
// the bubble.
func (r *LossRouter) SetRate(rate int64, jitter float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rate, r.jitter = rate, jitter
	if r.free == nil {
		r.free = map[string]time.Time{}
	}
}

// SetLoss changes the share of datagrams lost from now on.
func (r *LossRouter) SetLoss(loss float64) {
	r.mu.Lock()
	r.loss = loss
	r.mu.Unlock()
}

// SetDrop loses also every datagram drop says so of, from now on: a path
// that carries only some (small ones, one direction's).
func (r *LossRouter) SetDrop(drop func(qsimnet.Packet) bool) {
	r.mu.Lock()
	r.drop = drop
	r.mu.Unlock()
}

// SetDelay changes the delay of the datagrams sent from now on.
func (r *LossRouter) SetDelay(delay time.Duration) {
	r.mu.Lock()
	r.delay = delay
	r.mu.Unlock()
}

// NewLossRouter loses loss of the datagrams (seed's schedule) and delays
// the rest by delay.
func NewLossRouter(seed uint64, loss float64, delay time.Duration) *LossRouter {
	return &LossRouter{rng: rand.New(rand.NewPCG(seed, 0x52)), loss: loss, delay: delay, nodes: map[string]qsimnet.PacketReceiver{}} // #nosec G404 -- a seeded test schedule
}

// AddNode is qsimnet.Router's.
func (r *LossRouter) AddNode(addr net.Addr, rcv qsimnet.PacketReceiver) {
	r.mu.Lock()
	r.nodes[addr.String()] = rcv
	r.mu.Unlock()
}

// SendPacket is qsimnet.Router's: lost, or delivered Delay later.
func (r *LossRouter) SendPacket(p qsimnet.Packet) error {
	r.mu.Lock()
	lost := r.loss > 0 && r.rng.Float64() < r.loss || r.drop != nil && r.drop(p)
	to := p.To.String()
	rcv := r.nodes[to]
	wait := time.Duration(0)
	if r.rate > 0 && !lost {
		now := time.Now()
		start := maxTime(now, r.free[to])
		if start.Sub(now) > rateQueue {
			lost = true
		} else {
			on := float64(len(p.Data)) / float64(r.rate) * (1 + r.jitter*(2*r.rng.Float64()-1))
			r.free[to] = start.Add(time.Duration(on * float64(time.Second)))
			wait = r.free[to].Sub(now)
		}
	}
	delay := r.delay
	r.mu.Unlock()
	if !lost && rcv != nil {
		time.AfterFunc(wait+delay, func() { rcv.RecvPacket(p) })
	}
	return nil
}
