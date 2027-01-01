// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

// A tunnel's start is what follows its first registration at the relay: its
// shares are asked for, one after another, and then its TCP streams open
// (agent.Tunnel.Ready), since each names the shares whose policy the agent
// enforces. The agent serves its connection meanwhile, so a start may take
// as long as the relay's answers do: a relay ends an agent it heard nothing
// of for 45 s. A visit that comes before its share is known here is answered
// if the relay reads it (a share's address is the same after a restart, and
// the relay checks its policy); one whose TLS ends on this machine finds no
// stream that enforces the policy, and the relay refuses it, as it does
// while the agent is away.

// registrations are the connections of the run's agent that its relay
// accepted.
type registrations struct {
	mu      sync.Mutex
	n       int           // accepted in all
	up      int           // open now
	changed chan struct{} // closed at the next change
}

// change counts a registration (+1) or its end (-1).
func (r *registrations) change(by int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.up += by
	r.n += max(by, 0)
	if r.changed != nil {
		close(r.changed)
	}
	r.changed = make(chan struct{})
}

// now is how many were accepted and are open, and the next change.
func (r *registrations) now() (n, up int, changed <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.changed == nil {
		r.changed = make(chan struct{})
	}
	return r.n, r.up, r.changed
}

// lostNoticeWait is how long an agent may take to notice that its relay
// ended its registration: the silence it allows a connection.
const lostNoticeWait = 45 * time.Second

// again reports whether what was asked of the relay after the nth
// registration, and refused, is to be asked again: the agent has registered
// anew since, which again waits for when it has no connection, or when the
// relay said that it knows none (gone) and the agent is still to notice.
func (r *registrations) again(ctx context.Context, n int, gone bool) bool {
	notice, cancel := context.WithTimeout(ctx, lostNoticeWait)
	defer cancel()
	for {
		now, up, changed := r.now()
		wait := ctx // no connection: the agent dials until it has one or ends
		if up > 0 {
			if now > n {
				return true
			}
			if !gone || notice.Err() != nil {
				return false
			}
			wait = notice
		}
		select {
		case <-changed:
		case <-wait.Done():
			if ctx.Err() != nil {
				return false
			}
		}
	}
}

// saysUnregistered reports whether a share request's refusal says that the
// relay holds no registration of the agent (the relay server's
// checkShareService; it has no code of its own).
func saysUnregistered(status int, body string) bool {
	return status == http.StatusBadRequest && strings.Contains(body, "is not connected")
}

// askShare asks the relay for cfg's share, again after each registration
// the agent had to make meanwhile (the one the request was for is gone),
// unless the relay refused the share itself.
func (t *tunnelRun) askShare(cfg *Config) ShareIssueResult {
	request := t.request
	if request == nil {
		request = RequestShareURL
	}
	for {
		n, _, _ := t.regs.now()
		r := request(t.watchCtx, cfg)
		if r.URL != "" || r.refused || !t.regs.again(t.watchCtx, n, r.unregistered) {
			return r
		}
		log.Printf("share URL: this machine had to connect to the relay again; asking again")
	}
}

// snapshot is t's config as it is now, for a start that runs beside the
// connections: each writes what the relay resolved into t.cfg.
func (t *tunnelRun) snapshot() *Config {
	t.cfgMu.Lock()
	defer t.cfgMu.Unlock()
	cfg := *t.cfg
	cfg.Services = slices.Clone(cfg.Services)
	return &cfg
}

// start asks for the run's shares, beside its connections, and lets their
// TCP streams open; header is the first connection's.
func (t *tunnelRun) start(header map[string][]string) {
	t.banner(header)
	if t.watchCtx.Err() != nil {
		return // the run is over: nothing started
	}
	close(t.started)
	t.showUp()
	if t.cfg.OnConnected != nil {
		t.cfgMu.Lock() // it reads what a connection writes
		defer t.cfgMu.Unlock()
		t.cfg.OnConnected(t.cfg.AgentID)
	}
}

// showUp says that the agent is connected, once its start is over; until
// then the start is to say it.
func (t *tunnelRun) showUp() {
	if t.setHealthy() {
		fmt.Fprintf(os.Stderr, "%s — waiting for requests... (press Ctrl+C to stop)\n", cliutil.Green("Connected"))
	}
}

// setHealthy sets the health endpoint's answer: the start is over and a
// connection is up.
func (t *tunnelRun) setHealthy() bool {
	t.regs.mu.Lock() // the answer of the latest change stands
	defer t.regs.mu.Unlock()
	ok := t.regs.up > 0
	select {
	case <-t.started:
	default:
		ok = false
	}
	t.healthy.Store(ok)
	return ok
}
