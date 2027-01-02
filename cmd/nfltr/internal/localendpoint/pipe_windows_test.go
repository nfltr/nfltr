// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package localendpoint

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

// TestPipeEndToEnd runs on Windows: a client reaches the pipe, bytes pass
// both ways, and a second listener on the same name fails to start.
func TestPipeEndToEnd(t *testing.T) {
	spec := "pipe:nfltr-test-" + strings.ReplaceAll(t.Name(), "/", "-")
	ln, err := Listen(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck
	if _, err := Listen(spec); err == nil {
		t.Fatal("a second listener on the same pipe name started; want FILE_FLAG_FIRST_PIPE_INSTANCE to refuse it")
	}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = io.Copy(c, c)
		_ = c.Close()
	}()
	c, err := Dial(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, []byte("ping")) {
		t.Fatalf("echo: %q, %v", got, err)
	}
}

// TestPipeDACLIsCurrentUserOnly reads back the pipe's security descriptor
// shape: protected, one allow entry, for this user's SID.
func TestPipeDACLIsCurrentUserOnly(t *testing.T) {
	sa, err := currentUserOnly()
	if err != nil {
		t.Fatal(err)
	}
	sddl := sa.SecurityDescriptor.String()
	if !strings.HasPrefix(sddl, "D:P(A;;GA;;;S-1-") || strings.Count(sddl, "(") != 1 {
		t.Fatalf("pipe DACL %q: want one allow entry for the current user's SID", sddl)
	}
}

// TestPipeSDDL pins the pipe's DACL: protected, one allow entry, the user.
func TestPipeSDDL(t *testing.T) {
	if got := pipeSDDL("S-1-5-21-1-2-3-1001"); got != "D:P(A;;GA;;;S-1-5-21-1-2-3-1001)" {
		t.Fatal(got)
	}
}
