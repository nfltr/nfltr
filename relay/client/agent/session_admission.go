// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"fmt"
	"log/slog"
	"sync"

	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/pb"
)

// sessionAdmission holds the sessions of one relay tunnel, on its streams
// and its agent link, whose client is not admitted yet (sessionPlan.admits):
// at most maxUnadmitted, and maxUnadmittedBytes unread on the streams. One
// more is refused at once.
type sessionAdmission struct {
	slots *requestSlots
	bytes *byteBudget
}

func newSessionAdmission(logger *slog.Logger) *sessionAdmission {
	s := newRequestSlots(maxUnadmitted, logger)
	s.event = "tcp tunnel: session refused before its client was admitted"
	s.full = fmt.Sprintf("too many sessions at once: the agent holds %d in all whose client it has not admitted yet; try again", s.limit)
	s.share = fmt.Sprintf("too many sessions at once from one address: the agent holds %d from each whose client it has not admitted yet; try again", s.ofSource)
	return &sessionAdmission{slots: s, bytes: newByteBudget(maxUnadmittedBytes, maxUnadmittedBytesOfSource)}
}

// enter takes a place for the session open asks for, or refuses it.
func (a *sessionAdmission) enter(open *pb.TCPData) (*unadmitted, error) {
	source := sourceKey(clientAddr(open.GetClientAddr()))
	done, refusal := a.slots.admit(source)
	if done == nil {
		return nil, &ServiceRefusedError{Target: open.GetTargetAddr(), E2EE: open.GetE2Ee(), Answer: relayv1.ErrorReason_ERROR_REASON_LIMIT_EXCEEDED, Reason: refusal}
	}
	return &unadmitted{a: a, source: source, done: done}, nil
}

// unadmitted is one session's place in a sessionAdmission. A nil one holds
// none.
type unadmitted struct {
	a      *sessionAdmission
	source string
	done   func()

	mu       sync.Mutex
	unread   int64
	released bool
}

// take charges n bytes that came for the session; false: over the budget.
func (u *unadmitted) take(n int) bool {
	if u == nil {
		return true
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.released {
		return true
	}
	if !u.a.bytes.take(u.source, int64(n)) {
		u.a.slots.mu.Lock()
		defer u.a.slots.mu.Unlock()
		u.a.slots.logLocked(fmt.Sprintf("the sessions whose client the agent has not admitted yet hold %d MiB unread at once in all, %d MiB from one address", maxUnadmittedBytes>>20, maxUnadmittedBytesOfSource>>20), u.source)
		return false
	}
	u.unread += int64(n)
	return true
}

// read gives back n bytes the session read.
func (u *unadmitted) read(n int) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.released {
		u.unread -= int64(n)
		u.a.bytes.give(u.source, int64(n))
	}
}

// release gives the place back: the client is admitted, or the session over.
func (u *unadmitted) release() {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.released {
		u.released = true
		u.a.bytes.give(u.source, u.unread)
		u.done()
	}
}
