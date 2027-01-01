// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package updatecli

import (
	"bytes"
	"crypto/mldsa"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/releasesig"
)

func mldsaKey(t *testing.T, b byte) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{b}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// withMLDSASig adds manifest.json.mldsa.sig by k beside every manifest in files.
func withMLDSASig(t *testing.T, files map[string][]byte, k *mldsa.PrivateKey) map[string][]byte {
	t.Helper()
	for p, body := range files {
		if dir, ok := strings.CutSuffix(p, releasesig.ManifestFile); ok {
			sig, err := k.Sign(nil, body, nil)
			if err != nil {
				t.Fatal(err)
			}
			files[dir+releasesig.ManifestMLDSASigFile] = sig
		}
	}
	return files
}

// A build that pins an ML-DSA-65 release key updates only from a manifest
// whose Ed25519 and ML-DSA-65 signatures both verify.
func TestUpdateRequiresBothSignaturesOnceMLDSAIsPinned(t *testing.T) {
	pq, stranger := mldsaKey(t, 1), mldsaKey(t, 2)
	trust := []releasesig.Key{{Pub: seedKey(releaseSeed)}, {MLDSA: pq.PublicKey()}}

	t.Run("both verify", func(t *testing.T) {
		exe := installedNfltr(t, "v1.0.0")
		serveReleaseTrusting(t, withMLDSASig(t, signedRelease(t, []byte("new"), releaseSeed), pq), trust...)
		var stdout, stderr bytes.Buffer
		if rc := updateCmdIO([]string{"--apply"}, &stdout, &stderr, &http.Client{}); rc != 0 {
			t.Fatalf("rc=%d stderr=%s", rc, stderr.String())
		}
		assertBinary(t, exe, "new")
	})
	for _, tc := range []struct {
		name   string
		files  func() map[string][]byte
		refuse string
	}{
		{"no ML-DSA signature (downgrade)", func() map[string][]byte { return signedRelease(t, []byte("new"), releaseSeed) }, "no ML-DSA-65 signature"},
		{"ML-DSA signature by another key", func() map[string][]byte {
			return withMLDSASig(t, signedRelease(t, []byte("new"), releaseSeed), stranger)
		}, "ML-DSA-65 signature does not match"},
		{"Ed25519 signature by another key", func() map[string][]byte {
			return withMLDSASig(t, signedRelease(t, []byte("new"), strangerSeed), pq)
		}, "does not match any trusted release key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exe := installedNfltr(t, "v1.0.0")
			serveReleaseTrusting(t, tc.files(), trust...)
			var stdout, stderr bytes.Buffer
			rc := updateCmdIO([]string{"--apply"}, &stdout, &stderr, &http.Client{})
			assertRefused(t, exe, rc, stderr.String(), tc.refuse)
		})
	}
	// Without a pinned ML-DSA key (every release before the first that
	// ships one) the ML-DSA signature is neither needed nor read.
	t.Run("Ed25519-only build ignores it", func(t *testing.T) {
		exe := installedNfltr(t, "v1.0.0")
		serveRelease(t, withMLDSASig(t, signedRelease(t, []byte("new"), releaseSeed), stranger))
		var stdout, stderr bytes.Buffer
		if rc := updateCmdIO([]string{"--apply"}, &stdout, &stderr, &http.Client{}); rc != 0 {
			t.Fatalf("rc=%d stderr=%s", rc, stderr.String())
		}
		assertBinary(t, exe, "new")
	})
}

func assertBinary(t *testing.T, exe, want string) {
	t.Helper()
	if got, _ := os.ReadFile(exe); string(got) != want {
		t.Fatalf("binary = %q, want %q", got, want)
	}
}
