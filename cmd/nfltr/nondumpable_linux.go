// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import "golang.org/x/sys/unix"

// H4: an nfltr process may hold the account key (a node, the agent worker
// it launches, the hub's MCP server). Non-dumpable, no other process of the
// same uid without CAP_SYS_PTRACE can read its /proc/<pid>/environ (which
// keeps the exec environment after os.Unsetenv) or its memory, so an agent
// running as the node's user cannot read the key from its ancestors.
// Children exec'd from it are dumpable again (execve resets the flag).
func init() { _ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) }
