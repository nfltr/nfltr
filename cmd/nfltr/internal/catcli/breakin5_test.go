// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"slices"
	"strings"
	"testing"
)

// ssh takes the first value of an option: the pin (strict checking, the
// organisation's CA file, the alias the certificate must name, the KRL)
// comes before the user's own ssh arguments and the host, so arguments
// after -- cannot unpin the host key.
func TestBreakin5_SSHArgsCannotUnpin(t *testing.T) {
	extra := []string{"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "HostKeyAlias=evil", "-o", "RevokedHostKeys=none"}
	argv, err := sshArgv("nfltr", []string{"--plain=true"}, "-oProxyCommand=evil", "web-1/ssh", "web-1", testOrgID, "krl", "kh", extra)
	if err != nil {
		t.Fatal(err)
	}
	first := slices.Index(argv, extra[1])
	for _, opt := range []string{"StrictHostKeyChecking=yes", "HostKeyAlias=web-1.", `UserKnownHostsFile="kh"`, `RevokedHostKeys="krl"`, "ProxyCommand=nfltr pipe"} {
		i := slices.IndexFunc(argv, func(a string) bool { return strings.HasPrefix(a, opt) })
		if i < 0 || i > first || argv[i-1] != "-o" {
			t.Errorf("%s not before the user's arguments: %q", opt, argv)
		}
	}
	if i := slices.Index(argv, "-oProxyCommand=evil"); i < 1 || argv[i-1] != "-l" {
		t.Errorf("user name not an argument of -l: %q", argv)
	}
	// A target that would read as an ssh option is refused before ssh runs.
	if _, err := sshArgv("nfltr", nil, "", "-oProxyCommand=x/ssh", "-oProxyCommand=x", testOrgID, "krl", "kh", nil); err == nil {
		t.Error("machine name starting with - accepted")
	}
}
