// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/connend"
	"github.com/nfltr/nfltr/relay/client/relayoutage"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"google.golang.org/grpc/metadata"
)

// holdRedialMax caps the delay between a draining process's dials (half
// as much again with its jitter): well below holderGrace, the time a
// client goes on asking for a process that the relay does not have
// (relay-core spec/Takeover.tla GiveUp).
const holdRedialMax = time.Second

// drainHold keeps the sessions a connection cycle's process still holds in
// reach of their clients when the cycle's relay connection ends in its
// drain: another process took the agent over (replaced), or this one is
// stopping. A re-attach of such a session reaches only this process, so it
// dials the relay again, for its instance alone (dataplane.DrainHeader):
// the agent's name stays with the process that has it (relay-core
// spec/Takeover.tla Redial, NameStaysWithNewest; mutant
// redial-takes-name).
type drainHold struct {
	ds       *directServer
	replaced atomic.Pointer[error] // the relay's word that another process has the agent

	mu   sync.Mutex
	over bool // the cycle ended: no redial begins
	stop context.CancelFunc
	wg   sync.WaitGroup
}

// takenOver notes err, the ConnectHTTP stream's end by a takeover.
func (h *drainHold) takenOver(err error) { h.replaced.Store(&err) }

// tunnelEnded is what the cycle's TCP tunnel, which ended with err, ends
// the cycle with; in the process's drain it first serves the sessions held
// on connections of their own (serve), until none is left or the cycle
// ends. A replaced process's cycle ends with that word, never with a lost
// connection's error: such a cycle dials again under the agent's name,
// and took it back from the process that has it.
func (h *drainHold) tunnelEnded(ctx context.Context, stopping bool, err error, serve func(context.Context) error, logger *slog.Logger) error {
	if err != nil && connend.IsSessionReplaced(err) {
		h.takenOver(err)
	}
	if h.replaced.Load() == nil && !stopping {
		return err
	}
	h.mu.Lock()
	if h.over {
		h.mu.Unlock()
		return h.word(err)
	}
	ctx, h.stop = context.WithCancel(ctx)
	h.wg.Add(1)
	h.mu.Unlock()
	defer h.wg.Done()
	defer h.stop()
	since := time.Now()
	for n := 1; h.ds.holds() && ctx.Err() == nil; n++ {
		up := time.Now()
		serr := serve(ctx)
		if ctx.Err() != nil || !h.ds.holds() {
			break
		}
		logger.Info("a connection for the sessions this process still holds ended, connecting again", "error", serr)
		if serr != nil && connend.FatalClass(serr) != connend.NotFatal && !connend.IsSessionReplaced(serr) {
			break // the relay refuses this process: another try changes nothing
		}
		if time.Since(up) >= stableConnectionAfter {
			n, since = 1, time.Now()
		}
		select {
		case <-ctx.Done():
		case <-time.After(relayoutage.RedialDelay(n, since, holdRedialMax)):
		}
	}
	return h.word(err)
}

func (h *drainHold) word(err error) error {
	if r := h.replaced.Load(); r != nil {
		return *r
	}
	return err
}

// end ends the hold with its cycle and waits for its connection to close.
func (h *drainHold) end() {
	h.mu.Lock()
	h.over = true
	if h.stop != nil {
		h.stop()
	}
	h.mu.Unlock()
	h.wg.Wait()
}

// drainReplaced is the drain of a process that hears only at its reconnect
// (err) that another one replaced it: it serves the sessions it holds on
// connections for its instance alone, until they ended, as one told in time
// (waitIdleDraining's bounds). lastCtx is its last stream's, for its
// metadata.
func (a *agent) drainReplaced(ctx, lastCtx context.Context, targets sessionTargets, e2ee *e2eeTLSConfig, err error) {
	md, _ := metadata.FromOutgoingContext(lastCtx)
	tcpCtx, streamCtx, _, end := drainContexts(ctx, metadata.NewOutgoingContext(ctx, md), a.cfg.Drain)
	defer end()
	h := &drainHold{ds: targets.services.directServer()}
	h.takenOver(err)
	defer h.end()
	go func() {
		_ = h.tunnelEnded(tcpCtx, false, err, func(hctx context.Context) error {
			return a.serveHeld(hctx, streamCtx, targets, e2ee)
		}, a.logger)
	}()
	(&tcpStreamGrowth{held: h.ds.holds}).waitIdleDraining(ctx, a.cfg.Drain, time.Time{}, a.logger)
}

// serveHeld serves one connection of a draining process: a ConnectTCP
// stream that registers its instance alone.
func (a *agent) serveHeld(ctx, streamCtx context.Context, targets sessionTargets, e2ee *e2eeTLSConfig) error {
	dial := a.relayDialer()
	dial.park = nil // the agent's next connection resumes a parked link, never this one
	conn, err := dial.GRPC()
	if err != nil {
		return err
	}
	defer conn.Close() //nolint:errcheck
	streamCtx, cancel := context.WithCancel(metadata.AppendToOutgoingContext(streamCtx, dataplane.DrainHeader, "1"))
	defer cancel()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	return runTCPTunnel(ctx, pb.NewDispatcherClient(conn), dial, streamCtx, targets, e2ee, a.logger, &tcpStreamGrowth{stats: a.stats})
}
