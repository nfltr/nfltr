// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecli

import (
	"os/exec"
	"regexp"
	"testing"
)

// TestOSMachineIDIsIOPlatformUUID: gethostuuid(2) is the IOPlatformUUID
// ioreg prints, the id every Mac's saved host file holds (an id that
// differed would call every enrolment on this Mac a copy).
func TestOSMachineIDIsIOPlatformUUID(t *testing.T) {
	out, err := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		t.Skipf("ioreg: %v", err)
	}
	m := regexp.MustCompile(`"IOPlatformUUID" = "([0-9A-Fa-f-]+)"`).FindStringSubmatch(string(out))
	if m == nil {
		t.Skip("ioreg printed no IOPlatformUUID")
	}
	if got := osMachineID(); got != m[1] {
		t.Fatalf("osMachineID() = %q, ioreg's IOPlatformUUID %q", got, m[1])
	}
}
