// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
)

// front is serve's accept loop over the service's session queue
// (relay client agent.Service.Queue, no loopback port) when the limits or
// the mode need one (--once, --max-sessions, --session-timeout, --ssh,
// --exec, --recv, stdio). Without it a --forward service is nfltr up's
// tcp service unchanged.
type front struct {
	max       int           // open sessions at most (0: no limit)
	timeout   time.Duration // a session's longest life (0: none)
	once      bool          // done after the first session
	done      func()        // ends the command (once)
	serveConn func(net.Conn)
	target    string // dialled for each session when serveConn is nil
}

func (f *front) limited() bool { return f.max > 0 || f.timeout > 0 || f.once }

// start serves a new session queue until ctx ends and returns it: the
// service's target in this process.
func (f *front) start(ctx context.Context, target string) *agent.SessionQueue {
	q := agent.NewSessionQueue(0)
	context.AfterFunc(ctx, func() { _ = q.Close() })
	f.run(target, q)
	return q
}

// run serves ln's sessions in the background, each dialling target when
// serveConn is nil.
func (f *front) run(target string, ln net.Listener) {
	if f.once {
		f.max = 1
	}
	f.target = target
	go f.serve(ln)
}

func (f *front) serve(ln net.Listener) {
	var open atomic.Int32
	var ended sync.Once
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		if f.max > 0 && int(open.Add(1)) > f.max {
			open.Add(-1)
			refuse(c) // beyond --max-sessions
			continue
		} else if f.max == 0 {
			open.Add(1)
		}
		go func() {
			defer open.Add(-1)
			if f.timeout > 0 {
				t := time.AfterFunc(f.timeout, func() { _ = c.Close() })
				defer t.Stop()
			}
			f.session(c)
			_ = c.Close()
			if f.once {
				ended.Do(f.done)
			}
		}()
	}
}

// session serves c: serveConn, or the target's bytes both ways, a cut on
// either side a reset on the other as the agent's own join of a tcp
// service's sessions (pump).
func (f *front) session(c net.Conn) {
	if f.serveConn != nil {
		f.serveConn(c)
		return
	}
	t, err := net.Dial("tcp", f.target)
	if err != nil {
		refuse(c) // no target: a failure for the client, never a clean end of no bytes
		return
	}
	defer t.Close() //nolint:errcheck
	if f.timeout > 0 {
		tm := time.AfterFunc(f.timeout, func() { _ = t.Close() })
		defer tm.Stop()
	}
	_ = pump(c, t, t) // a cut resets the target and the session (pump)
}

// refuse resets c, a session beyond --max-sessions or whose target cannot
// be dialled: its client reads a
// failure, never a clean end of no bytes, after which nfltr pipe
// exited 0 with nothing (network-faults loss-20pct; nfltr-pipe resets
// such sessions: refuseOthers; TestFrontLimits).
func refuse(c net.Conn) {
	if r, ok := c.(interface{ Reset() error }); ok { // the agent's session (QueueConn)
		_ = r.Reset()
		return
	}
	_ = c.Close()
}
