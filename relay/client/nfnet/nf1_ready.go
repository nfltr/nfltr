// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/internal/relaydial"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

const (
	// readyHold is how long a data connection opened ahead (Ready) waits
	// for its session, from Ready on: the time a person takes to accept a
	// share they saw, not one a relay's budget for this address has to
	// carry for a screen left open.
	readyHold = 15 * time.Second
	// readyJoin is how long, from Ready on, a dial waits for one still
	// under way before it dials its own: one that hangs (the network went
	// between the two) costs a dial no more than this.
	readyJoin = 5 * time.Second
)

// readyConn is one data connection opened ahead.
type readyConn struct {
	hostport string
	cancel   context.CancelFunc // ends its dial, and closes it unless it was taken
	began    time.Time
	up       chan struct{}  // closed once the dial ended
	mux      *dataplane.Mux // set before up closes; nil: the dial failed
	over     bool           // closed, or taken (Dialer.mu)
}

// Ready opens the data connection to relay (an address's: a host with an
// optional port) that the Dialer's next session to an address there takes,
// while the caller still learns that address: a share's receiver knows the
// relay from the code, and the address only once the code is proved. It
// returns at once and says nothing of a failure: the session's own dial
// then does. No session is opened on it and nothing sent names one: the
// relay sees a connection of this machine's, as it did the pairing's
// (relay spec/FirstWords.tla Ready, QuietUnpaired). With direct on it opens
// a second one the same way, an extra one (DialOptions.Extra), for the
// control session of the address's first direct path, which goes beside that
// session: opened only then, it came up about three round trips after it,
// and the direct path as much later. One that no session
// takes within 15 s ends, as do an earlier one of the Dialer's and,
// at Close, this. ctx gives its values only.
func (d *Dialer) Ready(ctx context.Context, relay string, direct DirectMode) {
	d.watchReady(ctx, relay)
	d.openReady(ctx, relay, &d.ready, false, false)
	if direct != DirectOff && direct != DirectRelayed {
		d.openReady(ctx, relay, &d.readyControl, true, false)
	}
}

// watchReady opens, at each change of the device's network, the connections
// opened ahead that no session took yet again, and ends the Dialer's others
// from an address the host no longer has. The direct client's own watch does the
// latter too, but it begins with the first session: until then a session that
// took a connection of the network before waited out its liveness, 15 s.
func (d *Dialer) watchReady(ctx context.Context, relay string) {
	dev := agent.DeviceNetFrom(ctx)
	if dev == nil {
		return
	}
	d.watching.Do(func() {
		var os agent.NetMonitor
		if d.cfg.DialRelay == nil && relaydial.UDPFrom(ctx) == nil { // on a test's in-memory network: none
			os = netMonitor()
		}
		dev.Watch(d.life, os, func() {
			d.relayChangedOn(dev.Addrs)
			d.openReady(ctx, relay, &d.ready, false, true)
			d.openReady(ctx, relay, &d.readyControl, true, true)
		})
	})
}

// openReady opens a data connection to relay into slot, one of Ready's;
// again: in place of the one there, if there is one.
func (d *Dialer) openReady(ctx context.Context, relay string, slot **readyConn, extra, again bool) {
	addr := capaddr.Address{Relay: relay}
	r := &readyConn{hostport: d.nf1HostPort(addr), began: time.Now(), up: make(chan struct{})}
	hctx, cancel := context.WithTimeout(lifeCtx{d.life, context.WithoutCancel(ctx)}, readyHold)
	r.cancel = cancel
	d.mu.Lock()
	if d.closed || again && *slot == nil {
		d.mu.Unlock()
		cancel()
		return
	}
	last := *slot
	*slot = r
	d.mu.Unlock()
	if last != nil {
		last.cancel()
	}
	go func() {
		defer cancel()
		mux, err := d.nf1Upgrade(hctx, addr, extra)
		var ended <-chan struct{}
		if err == nil {
			if ended = d.nf1Serve(mux); ended == nil { // the Dialer closed
				mux = nil
			}
		}
		r.mux = mux
		close(r.up)
		if mux != nil {
			d.holdReady(hctx, slot, r, ended)
		}
	}()
}

// holdReady holds r, up and in slot, until hold ends, and closes it unless it
// was taken. One that ended before (ended) is no session's from then on, but
// stays in slot until its hold passes: a change of the network that ended it
// opens it again (watchReady).
func (d *Dialer) holdReady(hold context.Context, slot **readyConn, r *readyConn, ended <-chan struct{}) {
	drop := func() {
		d.mu.Lock()
		over := r.over
		r.over = true // no session takes it from here on
		d.mu.Unlock()
		if !over {
			d.dropMux(r.mux, false)
		}
	}
	select {
	case <-hold.Done():
	case <-ended:
		drop()
		<-hold.Done()
	}
	drop()
	d.mu.Lock()
	if *slot == r {
		*slot = nil
	}
	d.mu.Unlock()
}

// takeReady is slot's data connection opened ahead to hostport, once: nil
// when there is none, it is to another relay, or it did not come up.
func (d *Dialer) takeReady(ctx context.Context, slot **readyConn, hostport string) *dataplane.Mux {
	d.mu.Lock()
	r := *slot
	*slot = nil // one session's
	d.mu.Unlock()
	if r == nil {
		return nil
	}
	defer r.cancel()
	if !sameRelay(r.hostport, hostport) {
		return nil
	}
	select {
	case <-r.up:
	default: // under way
		join := time.NewTimer(time.Until(r.began.Add(readyJoin)))
		defer join.Stop()
		select {
		case <-r.up:
		case <-join.C:
			return nil
		case <-ctx.Done():
			return nil
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if r.over { // its hold passed, or it ended while it waited
		return nil
	}
	r.over = true
	return r.mux
}
