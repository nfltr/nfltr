// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"strings"
	"testing"
)

func TestSplitLoginBundle(t *testing.T) {
	if code, join, err := SplitLoginBundle([]byte(" enr_one \n")); err != nil || code != "enr_one" || join != nil {
		t.Fatalf("a bare code: %q %q %v", code, join, err)
	}
	b := "code enr_one\nroot sha256:r\nrecovery sha256:c\ntoken t1\n"
	code, join, err := SplitLoginBundle([]byte(b))
	if err != nil || code != "enr_one" || strings.Contains(string(join), "enr_one") {
		t.Fatalf("a bundle: %q %q %v", code, join, err)
	}
	if r, c, tok, err := ParseJoinBundle(join); err != nil || r != "sha256:r" || c != "sha256:c" || tok != "t1" {
		t.Fatalf("its join bundle: %q %q %q %v", r, c, tok, err)
	}
	for _, bad := range []string{
		"root sha256:r\nrecovery sha256:c\ntoken t1\n",      // no code
		"code enr_one\nroot sha256:r\ntoken t1\n",           // no recovery
		"code enr_one\nroot sha256:r\nrecovery x\nmore y\n", // an unknown line
	} {
		if _, _, err := SplitLoginBundle([]byte(bad)); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
