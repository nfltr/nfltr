// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecli

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// osMachineID is the Mac's IOPlatformUUID, from gethostuuid(2): a system
// call (microseconds), where ioreg's process took 11-30 ms on every
// command that reads the machine credential (pipe's first byte;
// TestOSMachineIDIsIOPlatformUUID: the same string ioreg prints).
func osMachineID() string {
	var u [16]byte
	var wait unix.Timespec // zero: do not wait
	// #nosec G103 -- gethostuuid(2) writes 16 bytes to the array passed
	if _, _, errno := unix.Syscall(unix.SYS_GETHOSTUUID, uintptr(unsafe.Pointer(&u[0])), uintptr(unsafe.Pointer(&wait)), 0); errno != 0 { // nosemgrep: use-of-unsafe-block -- the system call's two out pointers, as above
		return ""
	}
	return fmt.Sprintf("%X-%X-%X-%X-%X", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}
