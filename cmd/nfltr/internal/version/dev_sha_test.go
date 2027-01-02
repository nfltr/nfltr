// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package version

import (
	"runtime/debug"
	"testing"
)

// TestEffectiveBuildVersionWithDevSHA: when buildVersion is the unset-ldflags fallback "dev", the worker advertises a version
// label that includes the binary's actual VCS revision (from
// runtime/debug.BuildInfo) so operators can spot mixed-image pools at a
// glance. Without this, every dev-build worker reports nfltr.version=dev
// indistinguishably — a session-long source of "but I rebuilt my image"
// confusion (surfaced 2026-05-22 dispatch biofq9fi6 where workers 4-12
// were running an older bind-mounted binary than workers 1-3).
//
// Matrix:
//   - explicit release version → return as-is (don't append SHA suffix)
//   - "dev" + BuildInfo with VCS revision → "dev-<sha:7>"
//   - "dev" + BuildInfo without VCS revision → "dev" (back-compat)
//   - "dev" + nil BuildInfo (couldn't read) → "dev"
//   - empty buildVersion → behaves like "dev"
func TestEffectiveBuildVersionWithDevSHA(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		version   string
		buildInfo *debug.BuildInfo
		want      string
	}{
		{
			name:    "explicit release version returned verbatim",
			version: "v1.0.437",
			buildInfo: &debug.BuildInfo{
				Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abcdef1234567890abcdef"}},
			},
			want: "v1.0.437",
		},
		{
			name:    "dev + VCS revision → dev-<sha:7>",
			version: "dev",
			buildInfo: &debug.BuildInfo{
				Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abcdef1234567890abcdef"}},
			},
			want: "dev-abcdef1",
		},
		{
			name:      "dev + BuildInfo without VCS settings → dev",
			version:   "dev",
			buildInfo: &debug.BuildInfo{Settings: []debug.BuildSetting{}},
			want:      "dev",
		},
		{
			name:      "dev + nil BuildInfo → dev",
			version:   "dev",
			buildInfo: nil,
			want:      "dev",
		},
		{
			name:    "empty buildVersion behaves like dev",
			version: "",
			buildInfo: &debug.BuildInfo{
				Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "deadbeefcafebabedeadbeef"}},
			},
			want: "dev-deadbee",
		},
		{
			name:    "dev + short VCS revision (<7 chars) → dev-<full>",
			version: "dev",
			buildInfo: &debug.BuildInfo{
				Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}},
			},
			want: "dev-abc",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := effectiveBuildVersionWithSHA(tc.version, tc.buildInfo)
			if got != tc.want {
				t.Errorf("effectiveBuildVersionWithSHA(%q, %+v) = %q; want %q", tc.version, tc.buildInfo, got, tc.want)
			}
		})
	}
}
