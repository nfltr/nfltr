// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"slices"
	"sync"

	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/platform/util"
)

// AgentTable is the HTTP agents connected to this replica by id, and each
// machine's among them: an open by machine name reads one machine's agents,
// not all. The zero value is empty and ready to use.
type AgentTable struct {
	util.SyncMap[string, *HTTPStream] // Load and Range; every write is below

	mu        sync.Mutex // a write and its index entry are one step
	byMachine map[identity.MachineID][]string
}

// Store sets agentID's session.
func (t *AgentTable) Store(agentID string, s *HTTPStream) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.SyncMap.Store(agentID, s)
	if ref, err := identity.ParseAgentRef(agentID); err == nil && !slices.Contains(t.byMachine[ref.Machine], agentID) {
		if t.byMachine == nil {
			t.byMachine = map[identity.MachineID][]string{}
		}
		t.byMachine[ref.Machine] = append(t.byMachine[ref.Machine], agentID)
	}
}

// Delete removes agentID.
func (t *AgentTable) Delete(agentID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.SyncMap.Delete(agentID)
	t.unindexLocked(agentID)
}

// CompareAndDelete removes agentID when its session is s.
func (t *AgentTable) CompareAndDelete(agentID string, s *HTTPStream) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.SyncMap.CompareAndDelete(agentID, s) {
		return false
	}
	t.unindexLocked(agentID)
	return true
}

func (t *AgentTable) unindexLocked(agentID string) {
	ref, err := identity.ParseAgentRef(agentID)
	if err != nil {
		return
	}
	if left := slices.DeleteFunc(t.byMachine[ref.Machine], func(id string) bool { return id == agentID }); len(left) > 0 {
		t.byMachine[ref.Machine] = left
	} else {
		delete(t.byMachine, ref.Machine)
	}
}

// ofMachine is machine's agents here.
func (t *AgentTable) ofMachine(machine identity.MachineID) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.byMachine[machine])
}
