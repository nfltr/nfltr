// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !buffertrace

package inboxd

import "github.com/nfltr/nfltr/relay/client/phonebuffer"

// traceBuffer notes a step of send/spec/PhoneBuffer.tla (buffertrace_on.go).
func traceBuffer(string, phonebuffer.ID, string) {}
