// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/internal/quicfirst"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// A transfer to an nf1 address whose QUIC dial failed runs on TCP, where
// loss bounds each connection's rate. The network may let QUIC through a
// moment later: a burst of losses that took the handshake is over. A
// caller that can end one session and open another in its place (a share's
// receive) moves the transfer back: QUICAgain finds out when QUIC passes and
// keeps the connection it found out with for the next session, so the old
// session ends only once the new one's way to the relay is up (relay
// spec/RelayLeg.tla BDial, Back, KeepsLeg).

// ErrNoQUIC is QUICAgain's once QUIC is not to be had: the relay answered and
// refused it, the way out is a proxy or the caller's own, or as many dials
// failed as one Dialer makes (40).
var ErrNoQUIC = errors.New("no QUIC to the relay")

// keptHold is how long a data connection QUICAgain kept waits for its
// session.
const keptHold = 15 * time.Second

// QUICAgain dials QUIC to the relay of t's nf1 address, beside whatever
// sessions the Dialer has, until one dial comes up (nil: the Dialer's next
// session to an address there takes it, within 15 s), ctx ends (its error)
// or QUIC is not to be had (ErrNoQUIC). The first dial comes 5 s after the
// call, each one ends within 5 s, and after one that failed the next waits
// 5 s, from the 13th on a minute; a call after one that returned nil goes on
// from there. A Dialer makes 40 dials that fail at most, over all calls. No
// session is opened, and none ends: that is the caller's, one at a time.
func (d *Dialer) QUICAgain(ctx context.Context, t Target) error {
	hostport := d.nf1HostPort(t.Address)
	var proxy *url.URL
	if d.cfg.DialRelay == nil {
		proxy, _ = relayProxy(hostport)
	}
	first := !d.againUp.Swap(false)
	for ; ; first = true {
		wait, ok := d.again.Wait()
		if !ok {
			return ErrNoQUIC
		}
		if first {
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		r := d.nf1Race(ctx, hostport, proxy) // each time: its key is the network of now
		if r.quic == nil {
			return ErrNoQUIC
		}
		began := time.Now()
		err := d.keepQUIC(ctx, hostport, t.Address.Relay, r)
		switch {
		case err == nil:
			d.againUp.Store(true)
			return nil
		case ctx.Err() != nil:
			return ctx.Err()
		case d.life.Err() != nil:
			return errClosed
		case errors.Is(err, errQUICRefused):
			return errors.Join(ErrNoQUIC, err)
		}
		d.again.Failed()
		if r.key != "" {
			quicfirst.Failed(r.failures, r.key, began)
		}
	}
}

// keepQUIC makes one QUIC data connection to the relay at hostport by r and
// keeps it for the next session.
func (d *Dialer) keepQUIC(ctx context.Context, hostport, relay string, r relayRace) error {
	began := time.Now()
	dctx, cancel := context.WithTimeout(ctx, quicfirst.AgainBound)
	defer cancel()
	stop := context.AfterFunc(d.life, cancel)
	defer stop()
	nc, err := r.quic(dctx)
	if err != nil {
		return err
	}
	_ = nc.SetDeadline(began.Add(quicfirst.AgainBound))
	mux, _, err := dataplane.UpgradeExtra(dctx, nc, relay, dataWindow)
	if err != nil {
		_ = nc.Close()
		nu, ok := errors.AsType[*dataplane.NoUpgradeError](err)
		limit := ok && nu.Status == http.StatusTooManyRequests // for now
		if !limit && dctx.Err() == nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			err = errors.Join(errQUICRefused, err) // the relay was reached, and takes no data connection there
		}
		return err
	}
	_ = nc.SetDeadline(time.Time{})
	if q, ok := nc.(*quicConn); ok {
		d.cfg.PathLog.RelayQUIC(q.q)
	}
	ended := d.nf1Serve(mux)
	if ended == nil {
		return errClosed
	}
	if r.key != "" {
		quicfirst.Passed(r.failures, r.key)
	}
	hold, release := context.WithTimeout(d.life, keptHold)
	k := &readyConn{hostport: hostport, cancel: release, began: began, up: make(chan struct{}), mux: mux}
	close(k.up)
	d.mu.Lock()
	last := d.kept
	d.kept = k
	d.mu.Unlock()
	if last != nil {
		last.cancel()
	}
	go func() {
		defer release()
		d.holdReady(hold, &d.kept, k, ended)
	}()
	return nil
}

// muxOnTCP: m is an nf1 data connection that rides TCP.
func (d *Dialer) muxOnTCP(m *dataplane.Mux) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.tcpMux[m]
	return ok
}

// OnTCPLeg reports whether the session is relayed now and this side's own
// connection to the relay carries it over TCP where QUIC would be better: a
// dialled nf1 session on a TCP data connection (whether QUIC passes, the
// Dialer's QUICAgain finds out), or an accepted session of a share's address
// (ListenOptions.Share) on the agent's TCP connection while the agent has a
// QUIC one up beside it, on which the relay opens every new session.
func (c *Conn) OnTCPLeg() bool {
	if q, ok := c.s.(*agent.QueueConn); ok {
		return q.OnTCPLeg()
	}
	return c.onTCP.Load() && (c.ds == nil || c.ds.Path() == agent.PathRelayed)
}

// LeaveLeg cuts an accepted session at once, what was written to it and has
// not arrived with it, for the far end to open another in its place, which
// then rides the agent's better connection (OnTCPLeg). The far end reads a
// failure and re-attaches nothing. On a dialled session it is Reset.
func (c *Conn) LeaveLeg() error {
	if q, ok := c.s.(*agent.QueueConn); ok {
		q.LeaveLeg()
	}
	return c.Reset()
}
