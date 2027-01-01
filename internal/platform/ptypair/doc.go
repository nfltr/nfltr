// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package ptypair opens a pseudo-terminal pair (master, slave) on Linux
// and macOS: the sshd adapter's session terminals and tests that need a
// real controlling terminal (orgcli's approve confirmation).
package ptypair
