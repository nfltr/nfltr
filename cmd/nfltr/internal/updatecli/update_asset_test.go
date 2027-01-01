// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package updatecli

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// nfltr update downloads the file the release publishes for its own platform:
// on Android (Termux) GOOS is android, so a phone fetches nfltr-android-arm64,
// never the linux/arm64 binary Android cannot run.
func TestAssetNameFor(t *testing.T) {
	for _, tc := range []struct{ goos, goarch, want string }{
		{"android", "arm64", "nfltr-android-arm64"},
		{"linux", "arm64", "nfltr-linux-arm64"},
		{"windows", "amd64", "nfltr-windows-amd64.exe"},
		{"darwin", "arm64", "nfltr-darwin-arm64"},
	} {
		if got := assetNameFor(componentNfltr, tc.goos, tc.goarch); got != tc.want {
			t.Errorf("assetNameFor(%s/%s) = %q, want %q", tc.goos, tc.goarch, got, tc.want)
		}
	}
}

// The release publishes nfltr for android/arm64 (the Makefile's
// AGENT_PLATFORMS), so the asset above exists.
func TestReleasePublishesAndroid(t *testing.T) {
	mk, err := os.ReadFile("../../../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^AGENT_PLATFORMS \?= (.*)$`).FindSubmatch(mk)
	if m == nil || !strings.Contains(" "+string(m[1])+" ", " android/arm64 ") {
		t.Fatalf("AGENT_PLATFORMS does not list android/arm64: %q", m)
	}
}
