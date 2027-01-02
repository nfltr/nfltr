// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package directory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// InstanceIndex is implemented by the shared inventory: the replica that
// has a connection of an agent process, by the process's instance, so that
// a session's re-attach finds the process that holds the session on
// whichever replica it is (spec/Takeover.tla Reattach). The agent's own
// record names only its newest process's replica. The store keeps a hash
// of the instance, never the instance.
type InstanceIndex interface {
	// PutInstance says that agentID's process with instance i is
	// connected to this replica, for ttl. A record of another agent stays.
	PutInstance(ctx context.Context, i dataplane.Instance, agentID string, ttl time.Duration) error
	// InstanceHolder is the replica ("" for this one) and the agent of
	// instance i: ErrAgentNotConnected when no replica has it,
	// ErrUnavailable when the store failed.
	InstanceHolder(ctx context.Context, i dataplane.Instance) (podIP, agentID string, err error)
	// DeleteInstance removes i's record when it names this replica.
	DeleteInstance(ctx context.Context, i dataplane.Instance) error
}

var _ InstanceIndex = (*ipInventory)(nil)

// instanceAgent is the label of an instance's record that names its agent.
const instanceAgent = "agent"

func (d *ipInventory) instanceKey(i dataplane.Instance) string {
	h := sha256.Sum256(i[:])
	return "inventory:instance:" + d.getCacheKey("") + hex.EncodeToString(h[:])
}

// PutInstance implements InstanceIndex.
func (d *ipInventory) PutInstance(ctx context.Context, i dataplane.Instance, agentID string, ttl time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, d.opTimeout)
	defer cancel()
	_, err := d.inventory.SetAddIf(ctx, d.instanceKey(i), "", func(v *Value, _ int64) bool {
		return v == nil || v.Labels[instanceAgent] == agentID
	}, Value{PodIP: d.pod(), Labels: map[string]string{instanceAgent: agentID}}, ttl, "")
	return err
}

// InstanceHolder implements InstanceIndex.
func (d *ipInventory) InstanceHolder(ctx context.Context, i dataplane.Instance) (string, string, error) {
	ctx, cancel := context.WithTimeout(ctx, d.opTimeout)
	defer cancel()
	v, err := d.inventory.Get(ctx, d.instanceKey(i))
	switch {
	case err != nil && !errors.Is(err, ErrNotFound):
		return "", "", fmt.Errorf("%w: %w", ErrUnavailable, err)
	case v == nil || v.PodIP == "" || v.Labels[instanceAgent] == "":
		return "", "", ErrAgentNotConnected
	case v.PodIP == d.pod():
		return "", v.Labels[instanceAgent], nil
	}
	return v.PodIP, v.Labels[instanceAgent], nil
}

// DeleteInstance implements InstanceIndex.
func (d *ipInventory) DeleteInstance(ctx context.Context, i dataplane.Instance) error {
	ctx, cancel := context.WithTimeout(ctx, d.opTimeout)
	defer cancel()
	self := d.pod()
	_, err := d.inventory.DelIf(ctx, d.instanceKey(i), func(v *Value) bool { return v != nil && v.PodIP == self }, "")
	return err
}
