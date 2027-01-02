// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package replicahook

import (
	"context"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

type sharesKey struct{}

// WithShares is ctx carrying rv for compose.Serve, which budgets and ends
// the relayed legs of rv's boxes as a share relay's composition does.
func WithShares(ctx context.Context, rv *anonshare.Rendezvous) context.Context {
	return context.WithValue(ctx, sharesKey{}, rv)
}

// SharesFrom is the Rendezvous ctx carries, nil for a relay without one.
func SharesFrom(ctx context.Context) *anonshare.Rendezvous {
	rv, _ := ctx.Value(sharesKey{}).(*anonshare.Rendezvous)
	return rv
}
