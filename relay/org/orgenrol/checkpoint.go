// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

// The member log's checkpoint at an admin machine (spec/rootheld/MemberLog.tla Renew): the keeper of a machine whose key
// is an admin in its log signs a new checkpoint once the one it holds is
// orglog.CheckpointRenew (3 days) old, and has the issuer carry it; every
// keeper warns once the checkpoint it holds is orglog.CheckpointWarn (5
// days) old, two days before its machine admits no one.

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// CheckpointEvery is how often a keeper looks at its checkpoint's age.
const CheckpointEvery = time.Hour

// RenewCheckpoint signs and sends a checkpoint when m's key is an admin's
// (or the root's) in its log and the checkpoint m holds is at least
// orglog.CheckpointRenew old or there is none; m takes it at once. It names
// the newest numbers of the root's lists the machine was shown, so the
// relay is asked for both lists first. renewed is whether it signed one; a
// machine that is no admin signs none and errs nothing.
func RenewCheckpoint(ctx context.Context, mb Mailbox, m *orgmachine.Machine, now time.Time, wait time.Duration) (renewed bool, err error) {
	if at, _, ok := m.Verifier().CheckpointTime(); ok && now.Sub(at) < orglog.CheckpointRenew {
		return false, nil
	}
	_, key := m.Current()
	if key == nil {
		return false, nil
	}
	if _, err := m.Verifier().SignCheckpoint(key, now); errors.Is(err, orgid.ErrNotAdmin) {
		return false, nil // before anything is asked for
	}
	learnNumbers(ctx, mb, m, now, wait)
	line, err := m.Verifier().SignCheckpoint(key, now)
	if err != nil {
		return false, err
	}
	if err := SendCheckpoint(ctx, mb, m.OrgID(), line, wait); err != nil {
		return false, err
	}
	_, err = m.TakeCheckpoint(line, now)
	return true, err
}

// learnNumbers has m see the newest access rules and version of rules and
// members the relay holds, and what another process of the machine saw
// (spec/rootheld/RulesFloor.tla SignerLearns): a RenewOnly keeper reads
// neither otherwise. Best effort, up to wait: a checkpoint that names an
// older number than the newest lowers no machine's, and none signed at all
// would end every session in the end.
func learnNumbers(ctx context.Context, mb Mailbox, m *orgmachine.Machine, now time.Time, wait time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	_ = m.Reread()
	if sc, ok := mb.(orgid.StatusCopy); ok {
		if b, err := sc.OrgStatus(ctx, m.OrgID()); err == nil && b != nil {
			_, _ = m.TakeStatus(b, now)
		}
	}
	if hr, ok := mb.(HostedRelay); ok {
		if sd, err := hostedVersion(ctx, hr, m.OrgID()); err == nil {
			_, _ = m.TakeDelegation(sd)
		}
	}
}

// CheckpointWarning is the warning for a checkpoint signed at at, lapsing
// at until, at now: "" until it is orglog.CheckpointWarn old.
func CheckpointWarning(at, until, now time.Time) string {
	if now.Sub(at) < orglog.CheckpointWarn {
		return ""
	}
	return "no admin machine has renewed the member log's checkpoint since " + at.UTC().Format(time.RFC3339) +
		": every machine holding it admits no one from " + until.UTC().Format(time.RFC3339) + " (start an admin machine's nfltr daemon)"
}

// keepCheckpoint is the keeper's checkpoint round, every CheckpointEvery:
// the renewal at an admin machine, the warning at every machine (warn).
func keepCheckpoint(ctx context.Context, mb Mailbox, m *orgmachine.Machine, now func() time.Time, wait time.Duration, warn bool, logger *slog.Logger) {
	for ctx.Err() == nil {
		t := now()
		if renewed, err := RenewCheckpoint(ctx, mb, m, t, wait); err != nil {
			logger.Warn("org: the member log's checkpoint was not renewed", "error", err)
		} else if renewed {
			logger.Info("org: renewed the member log's checkpoint")
		}
		if at, until, ok := m.Verifier().CheckpointTime(); warn && !ok {
			logger.Warn("org: this machine holds no valid checkpoint of its member log: it admits no one")
		} else if w := CheckpointWarning(at, until, t); warn && w != "" {
			logger.Warn("org: " + w)
		}
		select {
		case <-ctx.Done():
		case <-time.After(CheckpointEvery):
		}
	}
}
