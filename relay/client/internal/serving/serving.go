// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package serving carries, in the context an agent connects with, the
// function its TCP tunnel calls each time the relay took a ConnectTCP
// stream: from then on the relay can open the agent's sessions. nfnet sets
// it (Listen returns once it was called); the agent calls it.
package serving

import "context"

type key struct{}

// With returns ctx carrying f.
func With(ctx context.Context, f func()) context.Context {
	return context.WithValue(ctx, key{}, f)
}

// From returns ctx's function, nil if none.
func From(ctx context.Context) func() {
	f, _ := ctx.Value(key{}).(func())
	return f
}
