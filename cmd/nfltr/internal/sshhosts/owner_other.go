// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package sshhosts

import "io/fs"

func ownedByUs(fs.FileInfo) bool { return true }
