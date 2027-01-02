// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"sync"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliapp"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliapp/cliapptest"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
)

var testDocTree = sync.OnceValues(func() (cliapp.DocTree, error) {
	bin, err := nfltrtestbin.Path()
	if err != nil {
		return cliapp.DocTree{}, err
	}
	return cliapptest.Tree(bin)
})

// docTreeForTest is the full command tree (every audience) as
// `nfltr docs generate --json --all` reports it.
func docTreeForTest(t *testing.T) cliapp.DocTree {
	t.Helper()
	tree, err := testDocTree()
	if err != nil {
		t.Fatalf("nfltr docs generate --json --all: %v", err)
	}
	return tree
}
