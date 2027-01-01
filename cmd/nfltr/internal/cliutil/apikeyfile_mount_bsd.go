// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || freebsd

package cliutil

import "golang.org/x/sys/unix"

const readOnlyFlag = unix.MNT_RDONLY
