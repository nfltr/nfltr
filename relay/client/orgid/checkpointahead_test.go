// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// An admin's checkpoint dated years after the verifier's clock is refused:
// taken, it would count as the newest for as long, no honest renewal would
// replace it, and a machine removed in an entry the verifier was kept from
// would be admitted past the life. The root's checkpoint signed now is
// taken, and one dated at the allowance for a signer's clock is too
// (MemberLog.tla CheckpointLapses; mutant cp-ahead-taken).
func TestCheckpointDatedAfterTheClockIsRefused(t *testing.T) {
	t.Parallel()
	o, l, _ := cpOrg(t)
	adm, admKey := o.person(t, "adm-1", "adm@acme.com", "ci")
	l.add(adm)
	key, err := orglog.EncodeKey(adm.PublicKey)
	check(t, err)
	l.sign(o.rootKey, orglog.OpDelegate, orglog.Delegate{Key: key, Person: "adm@acme.com", Machine: "adm-1"})
	_, err = o.ver.TakeLog(l.lines())
	check(t, err)
	by := func(at time.Time) []byte {
		line, err := orglog.SignCheckpoint(admKey, orglog.NewCheckpoint(l.log, nil, orglog.Numbers{}, at))
		check(t, err)
		return line
	}

	for _, ahead := range []time.Duration{10 * 365 * 24 * time.Hour, orglog.MaxCheckpointAhead + time.Second} {
		took, err := o.ver.TakeCheckpoint(by(t0.Add(ahead)), t0)
		if took || err == nil || !strings.Contains(err.Error(), "after this machine's clock") {
			t.Fatalf("a checkpoint dated %s after the clock: took %v, %v", ahead, took, err)
		}
		if _, _, ok := o.ver.CheckpointTime(); ok {
			t.Fatalf("the verifier holds a checkpoint after refusing one dated %s ahead", ahead)
		}
	}
	if took, err := o.ver.TakeCheckpoint(l.checkpointAt(t0), t0); err != nil || !took {
		t.Fatalf("the root's checkpoint signed now: %v %v", took, err)
	}
	if took, err := o.ver.TakeCheckpoint(by(t0.Add(orglog.MaxCheckpointAhead)), t0); err != nil || !took {
		t.Fatalf("a checkpoint dated at the allowance: %v %v", took, err)
	}
	if _, until, _ := o.ver.CheckpointTime(); until.After(t0.Add(orglog.MaxCheckpointAhead + orglog.MaxCheckpointLife)) {
		t.Fatalf("the checkpoint held lapses at %s, more than a life and the allowance after the clock", until.Format(time.RFC3339))
	}
}
