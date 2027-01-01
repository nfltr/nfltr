// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/directory"
	"github.com/nfltr/nfltr/relaycore/core/session/sessiontest/fake"
)

// askStream is a primary stream that hands the relay's agent-link control
// frames to the test.
type askStream struct {
	*fake.EndableStream
	asks chan string
}

func (s askStream) Send(f *pb.TCPData) error {
	if f.GetSessionId() == dataplane.AgentLinkSID {
		s.asks <- string(f.GetData())
	}
	return nil
}

// TestSetupOpensStayOffTheBulkConnections: a direct path's setup never
// opens on the agent link's bulk connections (spec/PunchRound.tla
// NoSetupBehindBulk). A control exchange waits for the control
// connection, asking the agent again each agentLinkDialWait until its
// context ends, and then fails rather than fall back to the bulk
// connection (mutant fallback-timer); a re-attach asks for a fresh
// connection under a name of its own and opens on that one alone, closed
// with it (mutant reattach-on-old); a fresh connection nobody asked for
// is refused.
func TestSetupOpensStayOffTheBulkConnections(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := NewTCPDispatcher(slog.New(slog.DiscardHandler), nil, nil)
		d.Link = &agentLink{d: d, Conns: map[string]map[io.Closer]linkConn{}, sessions: map[string]int{},
			grace: map[string]*linkGrace{}, graceFor: agentLinkResumeGrace}
		st := askStream{&fake.EndableStream{End: make(chan struct{})}, make(chan string, 64)}
		done := make(chan struct{})
		go func() { _ = d.RegisterStream("a", st, directory.Session{}, nil); close(done) }()
		defer func() { close(st.End); <-done }()
		waitStreamsOf(t, d, "a", 1)
		// The registration is done (its dial ask skipped: no link asked
		// for yet) before the link is marked asked, so every ask counted
		// below is the control exchange's.
		synctest.Wait()
		p := d.agentStream("a")
		d.Link.Mu.Lock()
		p.link.asked = dataplane.AgentLinkTCP
		d.Link.Mu.Unlock()
		if _, err := d.Link.bind(p.token, &closeCount{}, dataplane.AgentLinkTCP, ""); err != nil {
			t.Fatal(err)
		}

		// No control connection comes: asked for again, never the bulk one.
		ctx, cancel := context.WithTimeout(context.Background(), 5*agentLinkDialWait+agentLinkDialWait/2)
		_, _, err := d.Link.openFresh(ctx, p, false)
		cancel()
		if !errors.Is(err, errNoSetupConn) {
			t.Fatalf("a control exchange with no control connection: %v, want errNoSetupConn", err)
		}
		// Asks at 0, 1, ... 5 dial waits; the context ends mid-wait, so the
		// count has no boundary to race: more would ask twice in a wait.
		n := len(st.asks)
		for len(st.asks) > 0 {
			if a := <-st.asks; a != agentLinkDialControl {
				t.Fatalf("asked %q, want %q", a, agentLinkDialControl)
			}
		}
		if n != 6 {
			t.Fatalf("the relay asked for the control connection %d times in 5.5 dial waits, want 6", n)
		}

		// A re-attach: a fresh connection of its own.
		type res struct {
			peer string
			c    io.Closer
			err  error
		}
		got := make(chan res, 1)
		go func() {
			peer, c, err := d.Link.openFresh(context.Background(), p, true)
			got <- res{peer, c, err}
		}()
		ask := <-st.asks
		kind, ok := strings.CutPrefix(ask, agentLinkDialFresh)
		if !ok {
			t.Fatalf("a re-attach asked %q, want %s plus its name", ask, agentLinkDialFresh)
		}
		if _, err := d.Link.bind(p.token, &closeCount{}, dataplane.AgentLinkTCP, agentLinkFreshSuffix+"99"); !errors.Is(err, errNoFreshAsked) {
			t.Fatalf("a fresh connection nobody asked for: %v, want errNoFreshAsked", err)
		}
		fc := &closeCount{}
		if _, err := d.Link.bind(p.token, fc, dataplane.AgentLinkTCP, kind); err != nil {
			t.Fatal(err)
		}
		r := <-got
		if r.err != nil || r.peer != p.token+kind || r.c != fc {
			t.Fatalf("the re-attach opens on %q (%v, its own connection %t), want %q", r.peer, r.err, r.c == fc, p.token+kind)
		}
		d.Link.Mu.Lock()
		up := d.Link.upLocked(p)
		d.Link.Mu.Unlock()
		if !up {
			t.Fatal("the link is not up with its bulk connection")
		}
	})
}
