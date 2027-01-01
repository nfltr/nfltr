// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package replicahook lets relaycoretest run several relay cores in one
// process as replicas of one relay: compose.Serve takes a Replica from its
// context, shares its directory (as replicas share Redis) and forwards
// sessions to an agent on another replica on its link.
package replicahook

import (
	"context"

	"github.com/nfltr/nfltr/relaycore/core/directory"
	"github.com/nfltr/nfltr/relaycore/core/session"
)

// Replica is one replica's place in the set.
type Replica struct {
	// Directory is the set's shared directory.
	Directory directory.Cache
	// PodIP is this replica's address in the directory: where peers
	// reach the agents connected here.
	PodIP string
	// Link opens sessions to an agent on another replica (it is also a
	// session.TCPLinkOpener).
	Link session.PodDialer
	// Serve starts serving the sessions peers forward here, to t.
	Serve func(t *session.TCPDispatcher)
}

type key struct{}

// With is ctx carrying r for compose.Serve.
func With(ctx context.Context, r *Replica) context.Context {
	return context.WithValue(ctx, key{}, r)
}

// From is the Replica ctx carries, nil for a relay of its own.
func From(ctx context.Context) *Replica {
	r, _ := ctx.Value(key{}).(*Replica)
	return r
}
