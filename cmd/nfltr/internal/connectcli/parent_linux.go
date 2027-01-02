// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"os"
	"os/signal"

	"golang.org/x/sys/unix"
)

// armParentDeathSignal asks the kernel for SIGUSR2 when the parent exits
// (PR_SET_PDEATHSIG): immediate, where the pid poll takes up to its
// interval. SIGUSR2 is otherwise unused by nfltr. It reports whether the
// signal is armed.
func armParentDeathSignal(gone func()) bool {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, unix.SIGUSR2)
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGUSR2), 0, 0, 0); err != nil {
		signal.Stop(ch)
		return false
	}
	go func() {
		<-ch
		gone()
	}()
	return true
}
