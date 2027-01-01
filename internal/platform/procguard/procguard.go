// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package procguard checks liveness and terminates a previously recorded
// OS process/process-group from bare pid/pgid integers persisted to disk.
// It is the cross-process counterpart to mcpclient's commandProcessTree,
// which only operates on a live *exec.Cmd held in the same process that
// started it. procguard exists so a worker that restarted (and therefore
// holds no live *exec.Cmd for a task's prior subprocess) can still detect
// and clean up an orphaned child before deciding whether it is safe to
// resume the task.
package procguard

import (
	"time"
)

// terminationGrace is how long Terminate waits after SIGTERM (unix) before
// escalating to SIGKILL. Overridable in tests.
var terminationGrace = 2 * time.Second

// commandWaitDelay bounds how long Cmd.Wait keeps waiting for stdout/stderr
// copying goroutines to drain once Cancel has fired, before it gives up on
// them and returns anyway. Without it, a descendant that inherited the
// pipe fds but escaped the process group (e.g. via a platform that ignores
// Setpgid) can still hang the caller indefinitely.
const commandWaitDelay = 5 * time.Second
