// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package replicahook

import (
	"context"
	"net/http"

	"github.com/nfltr/nfltr/relaycore/core/session"
)

// SharePort serves a relay's one UDP port as a share relay's composition
// does: compose.Serve hands it its agent link (session.Core.ShareLink) and
// its /connect handler, and calls it until the relay's ctx ends.
type SharePort func(ctx context.Context, link *session.ShareLink, connect http.Handler)

type portKey struct{}

// WithSharePort is ctx carrying p for compose.Serve.
func WithSharePort(ctx context.Context, p SharePort) context.Context {
	return context.WithValue(ctx, portKey{}, p)
}

// SharePortFrom is the SharePort ctx carries, nil for a relay without one.
func SharePortFrom(ctx context.Context) SharePort {
	p, _ := ctx.Value(portKey{}).(SharePort)
	return p
}
