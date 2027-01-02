// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !identitytrace

package machinecli

func trace(string, bool, verdictFacts) {}

// TraceLogout is a no-op without -tags identitytrace.
func TraceLogout(LogoutStep) {}
