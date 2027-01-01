// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package updatecli

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

type zeros struct{ read int64 }

func (z *zeros) Read(p []byte) (int, error) {
	clear(p)
	z.read += int64(len(p))
	return len(p), nil
}

type binaryFrom struct {
	http.RoundTripper
	body io.Reader
}

func (b binaryFrom) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, assetName(componentNfltr)) {
		return &http.Response{StatusCode: http.StatusOK, ContentLength: -1, Body: io.NopCloser(b.body), Request: r}, nil
	}
	return b.RoundTripper.RoundTrip(r)
}

// A download that does not end is given up at maxBinary, before it fills
// the disk; the installed binary stays.
func TestUpdateRefusesAnEndlessDownload(t *testing.T) {
	//serial: replaces package variables
	exe := installedNfltr(t, "v1.0.0")
	serveRelease(t, signedRelease(t, []byte("new"), releaseSeed))
	prev := updateReplaceExecutable
	updateReplaceExecutable = func(_ string, _ os.FileMode, fill func(io.Writer) error) error { return fill(io.Discard) }
	t.Cleanup(func() { updateReplaceExecutable = prev })
	z := &zeros{}
	var stdout, stderr bytes.Buffer
	rc := updateCmdIO([]string{"--apply"}, &stdout, &stderr, &http.Client{Transport: binaryFrom{http.DefaultTransport, io.LimitReader(z, 1<<30)}})
	assertRefused(t, exe, rc, stderr.String(), "larger than any nfltr release")
	if z.read > 513<<20 {
		t.Fatalf("read %d bytes", z.read)
	}
}

// An installed version that is no release ("dev", or a binary that does not
// say) cannot be compared: --check shows the release, and --apply installs
// it only with --allow-older, which the refusal names.
func TestUpdateRefusesWhatItCannotCompare(t *testing.T) {
	//serial: replaces package variables
	for _, current := range []string{"dev", "unknown", "v1.2", "v2.0.0-rc1"} {
		exe := installedNfltr(t, current)
		serveRelease(t, signedRelease(t, []byte("new"), releaseSeed))
		var stdout, stderr bytes.Buffer
		if rc := updateCmdIO([]string{"--check"}, &stdout, &stderr, &http.Client{}); rc != 0 || !strings.Contains(stdout.String(), "v9.9.9") {
			t.Fatalf("%s: --check: rc=%d %q %q", current, rc, stdout.String(), stderr.String())
		}
		rc := updateCmdIO([]string{"--apply"}, &stdout, &stderr, &http.Client{})
		assertRefused(t, exe, rc, stderr.String(), "nfltr update --apply --allow-older")
		if rc := updateCmdIO([]string{"--apply", "--allow-older"}, &stdout, &stderr, &http.Client{}); rc != 0 {
			t.Fatalf("%s: --allow-older: rc=%d %q", current, rc, stderr.String())
		}
		if got, _ := os.ReadFile(exe); string(got) != "new" {
			t.Fatalf("%s: --allow-older left %q", current, got)
		}
	}
}
