// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !relaytrace

package anonshare

// spec/CodeJoin.tla's recorder without the relaytrace tag
// (codejoin_trace_on.go has it): no-ops the compiler drops.
type codeJoinTrace struct{}

func (*codeJoinTrace) open(int, At)       {}
func (*codeJoinTrace) join(int, At, bool) {}
