// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"math/rand/v2" // nosemgrep: math-random-used -- spreads a fleet's dials of a busy relay; no secret
	"net"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/relayoutage"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
)

// A relay that takes an agent's connection and does not answer it is up
// and has more connections than it can answer: after a restart every agent
// of a fleet reaches it within the same second, and a relay gives a
// connection 10 s to finish its handshake (its grpc.connection_timeout).
// Left to the gRPC connection, each agent then dialled again within a
// second of that end, so a fleet's dials came together again every 10 s
// and a relay that could not finish all of them at once finished none,
// for as long as the fleet was larger than it could answer in one go.
//
// So such a dial is the agent's to pace: a gRPC connection gets one
// connection to each address of the relay (relayDials), and what the next
// one waits for depends on how that one ended (redialPace):
//
//   - The relay ended it after stallAfter or more: the relay is there and
//     busy. The agent waits a random time up to stallBackoff, doubled for
//     each one in a row up to stallBackoffMax (stallDelay: exponential
//     backoff with full jitter), before it dials again on a new gRPC
//     connection. The dials of a fleet spread over that time, wider each
//     round, until the relay can answer them as they come.
//   - Nothing was heard, not even its end, in connectPatience, which is
//     longer than a relay lets a connection wait: the network swallows the
//     packets (or the relay cannot even drop a connection). The agent
//     dials again at once and spreads the time it gives the next connection
//     instead, by up to patienceSpread: it always has one under way, which
//     a network that is back answers at once.
//   - The relay ended it, after a silence: the network is back and this is
//     its first word (it dropped the connection during the silence). The
//     agent dials again at once, only once an outage, so a fleet
//     behind one network comes together once and is then spread as above.
//
// A relay that is down (its port refuses) costs it nothing to dial: those
// redials keep the short relayoutage.RedialDelay, so an agent is back
// within a second of its relay. Guards: TestFleetReturnsAfterARelayRestart,
// TestNetworkBackIsUsedAtOnce.
//
// stallBackoffMax bounds the fleet one relay gets back: agents that wait
// half of it on average and 10 s for the answer dial fleet/(max/2 + 10 s)
// times a second, which must stay under what the relay finishes; at 5
// minutes a relay that finishes 250 handshakes a second gets back 40,000
// agents (with one minute, 1,000 agents never returned to a relay that
// finishes 20 a second). Its price: after a relay took connections and
// dropped them unanswered for some three minutes on end, an agent is back
// up to 5 minutes after it answers again. That price is accepted: such a
// relay is broken, and getting a large fleet back to a working relay
// matters more.
const (
	stallAfter      = 5 * time.Second
	stallBackoff    = 10 * time.Second
	stallBackoffMax = 5 * time.Minute
	// connectPatience is the time a connection has to come up: the 10 s a
	// relay gives it and time for the word of its end to arrive.
	connectPatience = 15 * time.Second
	// patienceSpread is the most a connection after a silent one gets on
	// top. Both together stay under the 40 s after which the gRPC
	// connection's keepalive (grpcclient.KeepaliveParams) ends a silent
	// connection itself, which would read as the relay's end of it.
	patienceSpread = 20 * time.Second
	// stallLate: the relay's end of a connection this old was held up on
	// its way (a relay ends one after 10 s; the gRPC connection shows it
	// 0.3 s later).
	stallLate = 10750 * time.Millisecond
	// stallSettle is how long after its connect timeout a gRPC connection
	// has given up a connection it made.
	stallSettle = 15 * time.Second
)

// redialPace is what an agent learnt from the connections of this outage
// that did not come up; the connection loop's.
type redialPace struct {
	stalls int  // connections in a row the relay took, left unanswered and ended
	silent bool // nothing was heard on the last one, not even its end
	late   bool // the redial of a network that is back was made
}

// patience is the time the next connection has to come up.
func (p *redialPace) patience() time.Duration {
	if !p.silent {
		return connectPatience
	}
	return connectPatience + rand.N(patienceSpread) // #nosec G404 -- spreads a fleet's dials; no secret
}

// ended notes a connection the relay took that ended without coming up,
// and returns the wait before the next dial: short, that of a relay that
// refuses; the schedule's first step, however old the outage, on a path
// that was silent; or stallDelay's when the relay is busy.
func (p *redialPace) ended(e connEnds, short time.Duration) (wait time.Duration, busy bool) {
	switch {
	case e.silent:
		p.silent = true
		return relayoutage.RedialDelay(1, time.Now(), 0), false
	case e.waited < stallAfter:
		return short, false
	case !p.late && (p.silent || e.waited >= stallLate):
		p.late, p.silent = true, false
		return relayoutage.RedialDelay(1, time.Now(), 0), false
	}
	p.silent = false
	p.stalls++
	return stallDelay(p.stalls), true
}

// stallDelay is the wait before the dial after stalls connections in a row
// that the relay took, left unanswered and ended.
func stallDelay(stalls int) time.Duration {
	ceiling := min(stallBackoff<<min(stalls-1, 8), stallBackoffMax)
	return rand.N(ceiling + 1) // #nosec G404 -- spreads a fleet's dials; no secret
}

// errDialPaced fails a gRPC connection's second dial of an address.
var errDialPaced = errors.New("the relay took this connection's dial; the agent paces the next")

// relayDials is one gRPC connection's dials of its relay: each address
// gets one connection. A dial of an address the relay refused (or that
// did not answer the dial) is made again as the gRPC connection asks; one
// of an address that connected is refused here, and spent closes: the
// connection made there ended without coming up.
type relayDials struct {
	dial func(ctx context.Context, network, addr string) (net.Conn, error)

	mu      sync.Mutex
	made    map[string]madeConn // each address that connected
	ends    connEnds            // of the connections made that ended without coming up
	spent   chan struct{}
	isSpent bool
}

// madeConn is a connection made: when, and until when the gRPC connection
// lets it come up. at is zero once the relay answered it or its wait is
// counted.
type madeConn struct{ at, until time.Time }

// connEnds is how a gRPC connection's connections ended without coming
// up: the longest one's wait, and whether one had its whole time with no
// word from the relay, not even its end.
type connEnds struct {
	waited time.Duration
	silent bool
}

func (u *connEnds) add(c madeConn) {
	if !c.at.IsZero() {
		u.waited = max(u.waited, time.Since(c.at))
		u.silent = u.silent || !c.until.IsZero() && !time.Now().Before(c.until)
	}
}

func newRelayDials(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *relayDials {
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	return &relayDials{dial: dial, made: map[string]madeConn{}, spent: make(chan struct{})}
}

func (d *relayDials) dialTCP(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	if c, ok := d.made[addr]; ok {
		d.ends.add(c)
		d.made[addr] = madeConn{}
		if !d.isSpent {
			d.isSpent = true
			close(d.spent)
		}
		d.mu.Unlock()
		return nil, errDialPaced
	}
	d.mu.Unlock()
	c, err := d.dial(ctx, network, addr)
	if err == nil {
		until, _ := ctx.Deadline()
		d.mu.Lock()
		d.made[addr] = madeConn{time.Now(), until}
		d.mu.Unlock()
	}
	return c, err
}

// reached reports whether a dial connected.
func (d *relayDials) reached() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.made) > 0
}

// answered notes that the relay answered the connections made (the gRPC
// connection is up): their time is no wait for an answer.
func (d *relayDials) answered() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for addr := range d.made {
		d.made[addr] = madeConn{}
	}
}

// settle waits for the connections made, which have patience to do so, to
// come up (true: conn is ready) or to end without (false, and how).
func (d *relayDials) settle(ctx context.Context, conn *grpc.ClientConn, patience time.Duration) (ready bool, ends connEnds) {
	ctx, cancel := context.WithTimeout(ctx, patience+stallSettle)
	defer cancel()
	go func() {
		select {
		case <-d.spent:
			cancel()
		case <-ctx.Done():
		}
	}()
	conn.Connect() // an idle connection dials, which shows here what became of the one made
	for s := conn.GetState(); s != connectivity.Ready; s = conn.GetState() {
		if !conn.WaitForStateChange(ctx, s) {
			d.mu.Lock()
			defer d.mu.Unlock()
			for _, c := range d.made {
				d.ends.add(c)
			}
			return false, d.ends
		}
	}
	d.answered()
	return true, connEnds{}
}
