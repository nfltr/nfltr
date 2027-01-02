// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import "testing"

func TestConnectAttempts(t *testing.T) {
	for retries, want := range map[int]int{-1: 1, 0: 1, 1: 1, 12: 12} {
		if got := ConnectAttempts(retries); got != want {
			t.Errorf("ConnectAttempts(%d) = %d, want %d", retries, got, want)
		}
	}
}
