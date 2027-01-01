// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package httpingress

import (
	"log/slog"
	"sync"
)

// lateCancels are the cancels owed to agents that still send transactions
// nobody waits for: at most lateCancelsPerAgent an agent, sent by one
// goroutine an agent, which runs only while it owes some.
type lateCancels struct {
	mu   sync.Mutex
	owed map[string]map[string]struct{} // agent id → transaction ids; an entry while its goroutine runs
}

// cancelLate tells agentID to stop sending transactionID, whose caller is
// gone, without waiting: best effort, once however many of its chunks came
// before the cancel went out.
func (p *proxy) cancelLate(agentID, transactionID string, logger *slog.Logger) {
	if len(transactionID) > maxTransactionID {
		return // no request of this relay's
	}
	l := &p.late
	l.mu.Lock()
	defer l.mu.Unlock()
	if owed, running := l.owed[agentID]; running {
		if len(owed) < lateCancelsPerAgent {
			owed[transactionID] = struct{}{}
		}
		return
	}
	if l.owed == nil {
		l.owed = map[string]map[string]struct{}{}
	}
	l.owed[agentID] = map[string]struct{}{transactionID: {}}
	go p.sendLate(agentID, logger)
}

// sendLate sends what agentID is owed until nothing is, or until it took
// none within one cancel's bound (cancelAgentRequest): then the rest is
// dropped.
func (p *proxy) sendLate(agentID string, logger *slog.Logger) {
	l := &p.late
	for {
		l.mu.Lock()
		txn, more := "", false
		for txn = range l.owed[agentID] {
			more = true
			break
		}
		if !more {
			delete(l.owed, agentID)
			l.mu.Unlock()
			return
		}
		delete(l.owed[agentID], txn)
		l.mu.Unlock()
		if p.cancelAgentRequest(agentID, txn, logger) != nil {
			l.mu.Lock()
			delete(l.owed, agentID)
			l.mu.Unlock()
			return
		}
	}
}
