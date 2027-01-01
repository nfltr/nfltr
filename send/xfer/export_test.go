// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

// ObjectParts sets the size of o's parts, for tests outside this package.
func ObjectParts(o *Receiving, n int64) { o.part = n }
