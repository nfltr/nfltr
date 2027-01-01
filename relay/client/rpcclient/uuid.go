// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package rpcclient

import (
	"crypto/rand"
	"fmt"
)

// newUUID returns a random (version 4) UUID string. It replaces a UUID
// library so that relay/client links nothing that imports database/sql
// (the relay core's store-free boundary), at the client's Go floor.
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never returns an error
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
