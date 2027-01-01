// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package directory

import (
	"context"
	"errors"

	"github.com/nfltr/nfltr/relaycore/core/identity"
)

// MachineIndex is implemented by the shared inventory: a machine's agents,
// from a set of its own kept in the same store step as each record (as
// ServiceIndex's), so an open by machine name costs that machine's agents,
// not every agent connected to the relay.
type MachineIndex interface {
	// MachineAgents returns the agents of machine that have a live
	// record, in no particular order.
	MachineAgents(ctx context.Context, machine identity.MachineID) ([]string, error)
}

var _ MachineIndex = (*ipInventory)(nil)

func (d *ipInventory) machineKey(machine identity.MachineID) string {
	return "inventory:machine:" + d.getCacheKey("") + string(machine)
}

// agentSets are the sets every record of agentID puts it in: the active set
// and, for a machine's agent, its machine's.
func (d *ipInventory) agentSets(agentID string) []string {
	sets := []string{d.activeAgentSetKey()}
	if ref, err := identity.ParseAgentRef(agentID); err == nil {
		sets = append(sets, d.machineKey(ref.Machine))
	}
	return sets
}

// MachineAgents implements MachineIndex.
func (d *ipInventory) MachineAgents(ctx context.Context, machine identity.MachineID) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, d.opTimeout)
	defer cancel()
	key := d.machineKey(machine)
	members, err := d.inventory.SInter(ctx, key)
	if err != nil {
		return nil, err
	}
	var out, stale []string
	for _, agentID := range members {
		v, err := d.inventory.Get(ctx, d.getCacheKey(agentID))
		switch {
		case errors.Is(err, ErrNotFound) || err == nil && v == nil:
			stale = append(stale, agentID)
		case err != nil:
			return nil, err
		case v.PodIP != "":
			out = append(out, agentID)
		}
	}
	if err := d.prune(ctx, key, stale, recordGone); err != nil {
		d.logger.Warn("failed to prune stale machine index members", "count", len(stale), "error", err)
	}
	return out, nil
}
