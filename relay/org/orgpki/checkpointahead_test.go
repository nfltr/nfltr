// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"bytes"
	"crypto"
	"errors"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// The issuer carries no checkpoint dated after its clock: an admin's,
// dated years ahead, is refused when it arrives, and one the issuer holds
// already (its stored one) gives way to the root's renewal, which is "not
// newer" by date (mutants cp-ahead-carried, cp-ahead-held-stays).
func TestIssuerCarriesNoCheckpointDatedAfterItsClock(t *testing.T) {
	t.Parallel()
	o := newLogOrg(t)
	admin := newKey(t)
	o.must(t, o.root, orglog.OpMachineAdd, orglog.MachineAdd{Key: encKey(t, admin.Public()), Machine: "adm-1", Person: o.owner, Groups: []string{"db"}})
	o.must(t, o.root, orglog.OpDelegate, orglog.Delegate{Key: encKey(t, admin.Public()), Person: o.owner, Machine: "adm-1"})
	cp := func(s crypto.Signer, at time.Time) []byte {
		l, err := PinMemberLog(o.root.Public(), o.iss.MemberLog())
		if err != nil {
			t.Fatal(err)
		}
		line, err := orglog.SignCheckpoint(s, orglog.NewCheckpoint(l, nil, orglog.Numbers{}, at))
		if err != nil {
			t.Fatal(err)
		}
		return line
	}
	future := cp(admin, t0.Add(10*365*24*time.Hour))
	if took, err := o.iss.TakeCheckpointAt(future, t0); took || !errors.Is(err, ErrRefused) {
		t.Fatalf("a checkpoint dated ten years ahead: took %v, %v", took, err)
	}
	if o.iss.Checkpoint() != nil && bytes.Equal(o.iss.Checkpoint(), future) {
		t.Fatal("the issuer carries the refused checkpoint")
	}
	if took, err := o.iss.TakeCheckpointAt(cp(admin, t0.Add(orglog.MaxCheckpointAhead)), t0); err != nil || !took {
		t.Fatalf("a checkpoint dated at the allowance: %v %v", took, err)
	}

	// One held already (TakeCheckpoint reads no clock: the stored one).
	if took, err := o.iss.TakeCheckpoint(future); err != nil || !took {
		t.Fatalf("the stored checkpoint: %v %v", took, err)
	}
	renewal := cp(o.root, t0.Add(24*time.Hour))
	if took, err := o.iss.TakeCheckpointAt(renewal, t0.Add(24*time.Hour)); err != nil || !took || !bytes.Equal(o.iss.Checkpoint(), renewal) {
		t.Fatalf("the root's renewal beside a held checkpoint dated ahead: took %v, %v", took, err)
	}
	if took, err := o.iss.TakeCheckpointAt(cp(o.root, t0.Add(23*time.Hour)), t0.Add(24*time.Hour)); err != nil || took {
		t.Fatalf("an older checkpoint beside the renewal: took %v, %v", took, err)
	}
}
