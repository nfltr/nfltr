// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build js

package anoncli

import (
	"context"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/share/lan"
)

// A page has no UDP: it is on no local share.
func (*Outgoing) local(context.Context) (*Outgoing, error) { return nil, lan.ErrNoNetwork }

func (*Claiming) claimLocal(context.Context, Target) (*Incoming, error) {
	return nil, anonshare.ErrUpdate
}
