// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"errors"
	"os"
	"syscall"
	"testing"

	"github.com/nfltr/nfltr/relay/client/nfnet"
)

// TestFailedDiskIsNoLostConnection: a receive that its disk failed is not
// said to have lost its connection (an errno is a net.Error), and one that
// found no way to the relay for its files is.
func TestFailedDiskIsNoLostConnection(t *testing.T) {
	t.Parallel()
	disk := &os.PathError{Op: "write", Path: "big.bin", Err: syscall.EIO}
	if err := sessionErr(disk, ErrSenderGone); errors.As(err, new(ErrConnLost)) || !errors.Is(err, syscall.EIO) {
		t.Errorf("a failed write is said as %v", err)
	}
	away := &nfnet.Error{Code: nfnet.CodeUnreachable, Message: "network is unreachable"}
	if err := sessionErr(away, ErrSenderGone); !errors.As(err, new(ErrConnLost)) {
		t.Errorf("no way to the relay is said as %v, want ErrConnLost", err)
	}
}
