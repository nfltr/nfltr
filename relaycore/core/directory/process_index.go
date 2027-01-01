// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package directory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// ProcessIndex is implemented by the shared inventory: the last process of
// an agent, for each credential (Session.Credential: another one takes no
// session over), that a relay took as a new one. It outlives that process's
// session and connections, so that a process that was replaced while it had
// no connection, and so never heard it, is told when it dials again
// (spec/Takeover.tla Reconnect, NameStaysWithNewest).
type ProcessIndex interface {
	// Replaced reports whether the agent's last new process of credential
	// is another than i: it replaced i. No record: false.
	Replaced(ctx context.Context, agentID, credential string, i dataplane.Instance) (bool, error)
	// PutProcess says that process i (zero: one that names itself to no
	// relay) has the agent's session s, claimed as a new process or, with
	// again, as one a relay took before.
	PutProcess(ctx context.Context, agentID string, i dataplane.Instance, s Session, again bool) error
}

var _ ProcessIndex = (*ipInventory)(nil)

// processOf is the label of an agent's last new process: a hash of its
// instance, never the instance.
const processOf = "process"

func processLabel(i dataplane.Instance) string {
	h := sha256.Sum256(i[:])
	return hex.EncodeToString(h[:])
}

func (d *ipInventory) processKey(agentID, credential string) string {
	return "nfltr:agent-process:" + credential + ":" + d.getCacheKey(agentID)
}

// replaces reports whether v's process replaced i.
func (v *Value) replaces(i dataplane.Instance) bool {
	return v != nil && v.Labels[processOf] != processLabel(i)
}

// Replaced implements ProcessIndex.
func (d *ipInventory) Replaced(ctx context.Context, agentID, credential string, i dataplane.Instance) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, d.opTimeout)
	defer cancel()
	v, err := d.inventory.Get(ctx, d.processKey(agentID, credential))
	if err != nil && !errors.Is(err, ErrNotFound) {
		return false, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return v.replaces(i), nil
}

// PutProcess implements ProcessIndex. Of two new processes the later claim
// stays (Session.Seq), as in the agent's record. A process that comes again
// keeps its own record alive and starts none: with no record (a store that
// restarted empty) nobody knows which of two is the newer.
func (d *ipInventory) PutProcess(ctx context.Context, agentID string, i dataplane.Instance, s Session, again bool) error {
	ctx, cancel := context.WithTimeout(ctx, d.opTimeout)
	defer cancel()
	_, err := d.inventory.SetAddIf(ctx, d.processKey(agentID, s.Credential), "", func(v *Value, _ int64) bool {
		if again {
			return v != nil && !v.replaces(i)
		}
		return v == nil || v.Seq <= s.Seq
	}, Value{Seq: s.Seq, Labels: map[string]string{processOf: processLabel(i)}}, seqTTL, "")
	return err
}
