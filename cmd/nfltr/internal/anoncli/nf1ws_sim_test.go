// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1/visitor/visitortest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
)

// TestNF1ShareOverRelayWebSocket: the browser's receive (nf1dial_js.go)
// on the sim: each session is a WebSocket to the nf1 relay's /nf1/v1
// (subprotocol nf1.v1), the rid its first message, then nf1.Handshake.
// The sender has no account; the box binds its address, so the transfer
// completes relayed, under the box's budget.
func TestNF1ShareOverRelayWebSocket(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newNF1Lab(t)
		src := tree(t)
		s := l.send(t, src)
		te := tenv(t)
		dial := te.nf1Config(simNF1Host).DialRelay
		var opened atomic.Int32
		te.nf1Open = func(ctx context.Context, tg nfnet.Target, first []byte) (nf1Session, error) {
			opened.Add(1)
			return openNF1WS(ctx, dial, tg.Address, first)
		}
		in := l.claim(t, s.o.Code)
		dir := t.TempDir()
		res, err := in.Accept(l.ctx, dir, nil)
		if err != nil {
			t.Fatalf("accept: %v", err)
		}
		if err := <-s.done; err != nil {
			t.Fatalf("run: %v", err)
		}
		if res != s.res || res.Files != 2 || opened.Load() == 0 {
			t.Fatalf("received %+v over %d WebSocket sessions, sent %+v", res, opened.Load(), s.res)
		}
		same(t, src, filepath.Join(dir, "photos"))
	})
}

// openNF1WS is a browser's relayed session (visitortest.OpenRelayed).
func openNF1WS(ctx context.Context, dial func(context.Context, string) (net.Conn, error), addr capaddr.Address, first []byte) (nf1Session, error) {
	c, err := visitortest.OpenRelayed(ctx, dial, addr, first)
	if err != nil {
		return nil, err
	}
	return c, nil
}
