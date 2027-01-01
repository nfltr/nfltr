// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecli

import "os"

// osMachineID is the systemd machine id (machine-id(5)); Android has none.
func osMachineID() string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(p); err == nil && len(b) > 0 { // #nosec G304 -- the two fixed machine-id paths
			return string(b)
		}
	}
	return ""
}
