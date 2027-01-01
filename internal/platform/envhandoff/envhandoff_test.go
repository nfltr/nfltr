// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package envhandoff

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestHandoffRestoresTheEnvInTheChild(t *testing.T) {
	if os.Getenv("ENVHANDOFF_CHILD") == "1" {
		if os.Getenv("OTHER") != "" {
			os.Exit(3) // exec environ must not leak through
		}
		if err := Restore(); err != nil {
			os.Exit(4)
		}
		if os.Getenv("SECRET") != "a=b" || os.Getenv(FDEnv) != "" {
			os.Exit(5)
		}
		os.Exit(0)
	}
	f, childEnv, send, _, err := Pipe([]string{"SECRET=a=b", "X=y"})
	if err != nil {
		t.Fatal(err)
	}
	c := exec.Command(os.Args[0], "-test.run=TestHandoffRestoresTheEnvInTheChild")
	c.Env = append(childEnv, "ENVHANDOFF_CHILD=1")
	c.ExtraFiles = []*os.File{f}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	send()
	if err := c.Wait(); err != nil {
		t.Fatalf("child: %v", err)
	}
	if strings.Contains(strings.Join(c.Env, " "), "SECRET") {
		t.Fatal("secret in exec env")
	}
}

func TestRestoreFailsClosedOnAnUnreadableDescriptor(t *testing.T) {
	t.Setenv(FDEnv, "notanumber")
	if Restore() == nil {
		t.Fatal("want an error")
	}
}
