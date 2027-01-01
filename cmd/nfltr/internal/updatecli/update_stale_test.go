// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package updatecli

import (
	"bytes"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/releasesig"
)

// withManifestDate signs the test's manifests as of d.
func withManifestDate(t *testing.T, d time.Time) {
	t.Helper()
	prev := manifestDate
	manifestDate = d
	t.Cleanup(func() { manifestDate = prev })
}

// A validly signed manifest signed longer ago than MaxManifestAge (plus the
// clock-skew allowance) is refused: a mirror freezing users on an old
// release (TUF's freeze attack).
func TestUpdateRefusesStaleManifest(t *testing.T) {
	signed := time.Now().UTC().Add(-releasesig.MaxManifestAge - releasesig.ManifestClockSkew - time.Hour)
	withManifestDate(t, signed)
	exe := installedNfltr(t, "v1.0.0")
	serveRelease(t, signedRelease(t, []byte("new"), releaseSeed))

	var stdout, stderr bytes.Buffer
	rc := updateCmdIO([]string{"--apply"}, &stdout, &stderr, &http.Client{})
	assertRefused(t, exe, rc, stderr.String(), "the signed release manifest for nfltr v9.9.9 was signed "+signed.Format(time.DateOnly)+" (31 days ago; the limit is 30): a mirror or network may be hiding newer releases, or this machine's clock is wrong. Check the clock and retry; for an offline mirror you trust, --allow-stale skips this check")
	stderr.Reset()
	if rc := updateCmdIO([]string{"--check"}, &stdout, &stderr, &http.Client{}); rc == 0 || !strings.Contains(stderr.String(), "--allow-stale") {
		t.Fatalf("--check passed a stale manifest: rc=%d stderr=%s", rc, stderr.String())
	}

	stderr.Reset()
	if rc := updateCmdIO([]string{"--apply", "--allow-stale"}, &stdout, &stderr, &http.Client{}); rc != 0 {
		t.Fatalf("--allow-stale: rc=%d stderr=%s", rc, stderr.String())
	}
	if got, _ := os.ReadFile(exe); string(got) != "new" {
		t.Fatalf("--allow-stale: binary = %q", got)
	}
	want := "nfltr update: --allow-stale: not refusing nfltr v9.9.9's manifest, signed " + signed.Format(time.DateOnly) + " (31 days ago): a newer release may exist"
	if !strings.Contains(stderr.String(), want) {
		t.Fatalf("--allow-stale does not say what it skips: stderr %q lacks %q", stderr.String(), want)
	}
}

// A manifest within the bound, here at its edge, installs.
func TestUpdateAcceptsFreshManifest(t *testing.T) {
	withManifestDate(t, time.Now().UTC().Add(-releasesig.MaxManifestAge-releasesig.ManifestClockSkew+time.Hour))
	exe := installedNfltr(t, "v1.0.0")
	serveRelease(t, signedRelease(t, []byte("new"), releaseSeed))
	var stdout, stderr bytes.Buffer
	if rc := updateCmdIO([]string{"--apply"}, &stdout, &stderr, &http.Client{}); rc != 0 {
		t.Fatalf("rc=%d stderr=%s", rc, stderr.String())
	}
	if got, _ := os.ReadFile(exe); string(got) != "new" {
		t.Fatalf("binary = %q", got)
	}
}
