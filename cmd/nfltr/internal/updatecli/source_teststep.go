// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build nfltr_teststep

package updatecli

import (
	"encoding/hex"
	"os"

	"github.com/nfltr/nfltr/internal/platform/releasesig"
)

// A test's binary takes releases from NFLTR_TEST_DOWNLOADS, signed by the key
// whose public half NFLTR_TEST_RELEASE_KEY is (hex): that one alone.
func init() {
	base, key := os.Getenv("NFLTR_TEST_DOWNLOADS"), os.Getenv("NFLTR_TEST_RELEASE_KEY")
	if base == "" {
		return
	}
	updateDownloadBaseURL = base
	updateTrustedKeys = func() []releasesig.Key {
		pub, err := hex.DecodeString(key)
		if err != nil || len(pub) != 32 {
			return nil
		}
		return []releasesig.Key{{Pub: pub}}
	}
}
