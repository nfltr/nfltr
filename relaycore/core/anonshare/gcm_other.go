// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import "crypto/cipher"

// platformGCM is Go's AES-GCM (hardware AES and carry-less multiply).
func platformGCM(_ []byte, g cipher.AEAD) cipher.AEAD { return g }
