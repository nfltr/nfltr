// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package updatecli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/releasesig"
)

var (
	releaseSeed  = bytes.Repeat([]byte{1}, ed25519.SeedSize)
	strangerSeed = bytes.Repeat([]byte{2}, ed25519.SeedSize)
)

// manifestDate is the signing date of the manifests manifestRelease makes:
// now, so they are fresh (releasesig.MaxManifestAge).
var manifestDate = time.Now().UTC().Truncate(time.Second)

// assetName is name's release file for this platform.
func assetName(name string) string { return assetNameFor(name, runtime.GOOS, runtime.GOARCH) }

func seedKey(seed []byte) ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}

// signedRelease is release v9.9.9 (path → body) with this platform's
// binary and its manifest signed by seed.
func signedRelease(t *testing.T, binary, seed []byte) map[string][]byte {
	t.Helper()
	return componentRelease(t, componentNfltr, binary, seed)
}

// componentRelease is release v9.9.9 of component name in its own directory.
func componentRelease(t *testing.T, name string, binary, seed []byte) map[string][]byte {
	t.Helper()
	return manifestRelease(t, seed, "v9.9.9", name, binary, releasesig.File{Name: assetName(name), OS: runtime.GOOS, Arch: runtime.GOARCH})
}

// manifestRelease is release version of component name: binary served under
// every entry's name, and a manifest listing entries with binary's SHA-256,
// signed by seed, both in the version's directory and as the latest pointer.
func manifestRelease(t *testing.T, seed []byte, version, name string, binary []byte, entries ...releasesig.File) map[string][]byte {
	t.Helper()
	sum := sha256.Sum256(binary)
	files := map[string][]byte{}
	for i := range entries {
		entries[i].SHA256 = hex.EncodeToString(sum[:])
		files["/"+name+"/"+version+"/"+entries[i].Name] = binary
	}
	body, err := json.Marshal(releasesig.Manifest{Component: name, Version: version, Date: manifestDate, Files: entries})
	if err != nil {
		t.Fatal(err)
	}
	raw, sshsig, err := releasesig.Sign(seed, body)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"/" + name + "/", "/" + name + "/" + version + "/"} {
		files[dir+releasesig.ManifestFile] = body
		files[dir+releasesig.ManifestSigFile] = raw
		files[dir+releasesig.ManifestSSHSigFile] = sshsig
	}
	return files
}

// serveRelease serves files as the download base and trusts releaseSeed's
// key for the test.
func serveRelease(t *testing.T, files map[string][]byte) {
	t.Helper()
	serveReleaseTrusting(t, files, releasesig.Key{Pub: seedKey(releaseSeed)})
}

func serveReleaseTrusting(t *testing.T, files map[string][]byte, keys ...releasesig.Key) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	prevBase, prevKeys := updateDownloadBaseURL, updateTrustedKeys
	updateDownloadBaseURL = srv.URL
	updateTrustedKeys = func() []releasesig.Key { return keys }
	t.Cleanup(func() { updateDownloadBaseURL, updateTrustedKeys = prevBase, prevKeys })
}

// installedNfltr is an nfltr binary ("old") at version current that
// updateCmdIO updates.
func installedNfltr(t *testing.T, current string) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "nfltr")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	prevExe, prevBuild := updateResolveExecutable, buildVersion
	updateResolveExecutable = func() (string, error) { return exe, nil }
	buildVersion = current
	t.Cleanup(func() { updateResolveExecutable, buildVersion = prevExe, prevBuild })
	return exe
}

// assertRefused: rc != 0, stderr names want, the binary is untouched and
// no temp download is left.
func assertRefused(t *testing.T, exe string, rc int, stderr, want string) {
	t.Helper()
	if rc == 0 || !strings.Contains(stderr, want) {
		t.Fatalf("rc=%d, stderr %q lacks %q", rc, stderr, want)
	}
	if got, _ := os.ReadFile(exe); string(got) != "old" {
		t.Fatalf("binary replaced despite %s: %q", want, got)
	}
	assertOnlyBinary(t, exe)
}

// `nfltr update --apply` installs only a binary
// listed in a manifest signed by a trusted release key, and fails closed
// otherwise.
func TestUpdateVerifiesReleaseSignature(t *testing.T) {
	good := []byte("new nfltr binary")
	for _, tc := range []struct {
		name      string
		files     func() map[string][]byte
		wantError string
	}{
		{"signed release installs", func() map[string][]byte { return signedRelease(t, good, releaseSeed) }, ""},
		{"unsigned release is refused", func() map[string][]byte {
			f := signedRelease(t, good, releaseSeed)
			delete(f, "/nfltr/"+releasesig.ManifestSigFile)
			return f
		}, "not signed"},
		{"signature by another key is refused", func() map[string][]byte { return signedRelease(t, good, strangerSeed) }, "signature check failed"},
		{"tampered manifest is refused", func() map[string][]byte {
			f := signedRelease(t, good, releaseSeed)
			f["/nfltr/"+releasesig.ManifestFile] = bytes.Replace(f["/nfltr/"+releasesig.ManifestFile], []byte("v9.9.9"), []byte("v9.9.8"), 1)
			return f
		}, "signature check failed"},
		{"another component's manifest is refused", func() map[string][]byte {
			f := componentRelease(t, componentRelay, good, releaseSeed)
			for _, n := range []string{releasesig.ManifestFile, releasesig.ManifestSigFile} {
				f["/nfltr/"+n] = f["/nfltr-relay/"+n]
			}
			return f
		}, "is for nfltr-relay"},
		{"tampered binary is refused", func() map[string][]byte {
			f := signedRelease(t, good, releaseSeed)
			f["/nfltr/v9.9.9/"+assetName(componentNfltr)] = []byte("evil")
			return f
		}, "checksum mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exe := installedNfltr(t, "v1.0.0")
			serveRelease(t, tc.files())

			var stdout, stderr bytes.Buffer
			rc := updateCmdIO([]string{"--apply"}, &stdout, &stderr, &http.Client{})
			if tc.wantError == "" {
				if got, _ := os.ReadFile(exe); rc != 0 || !bytes.Equal(got, good) {
					t.Fatalf("rc=%d binary=%q stderr=%s", rc, got, stderr.String())
				}
				return
			}
			assertRefused(t, exe, rc, stderr.String(), tc.wantError)
		})
	}
}

// An older signed release served as the latest (a rollback
// or freeze) is refused; --allow-older installs it; the same version
// installs nothing.
func TestUpdateRefusesOlderManifest(t *testing.T) {
	older := []byte("nfltr v1.0.0")
	files := manifestRelease(t, releaseSeed, "v1.0.0", componentNfltr, older, releasesig.File{Name: assetName(componentNfltr), OS: runtime.GOOS, Arch: runtime.GOARCH})

	exe := installedNfltr(t, "v2.0.0")
	serveRelease(t, files)
	var stdout, stderr bytes.Buffer
	rc := updateCmdIO([]string{"--apply"}, &stdout, &stderr, &http.Client{})
	assertRefused(t, exe, rc, stderr.String(), "older than the installed v2.0.0")
	if rc := updateCmdIO([]string{"--check"}, &stdout, &stderr, &http.Client{}); rc == 0 {
		t.Fatal("--check passed an older manifest")
	}

	stdout.Reset()
	stderr.Reset()
	if rc := updateCmdIO([]string{"--apply", "--allow-older"}, &stdout, &stderr, &http.Client{}); rc != 0 {
		t.Fatalf("--allow-older: rc=%d stderr=%s", rc, stderr.String())
	}
	if got, _ := os.ReadFile(exe); !bytes.Equal(got, older) {
		t.Fatalf("--allow-older: binary = %q", got)
	}

	exe = installedNfltr(t, "v1.0.0")
	stdout.Reset()
	if rc := updateCmdIO([]string{"--apply"}, &stdout, &stderr, &http.Client{}); rc != 0 || !strings.Contains(stdout.String(), "already the latest") {
		t.Fatalf("same version: rc=%d stdout=%s", rc, stdout.String())
	}
	if got, _ := os.ReadFile(exe); string(got) != "old" {
		t.Fatalf("same version installed: %q", got)
	}
}

// A file the manifest lists under another platform's name,
// or this platform's name listed for another platform, is refused.
func TestUpdateRefusesFileRenamedAcrossPlatforms(t *testing.T) {
	otherOS, otherArch := "linux", "amd64"
	if runtime.GOOS == otherOS && runtime.GOARCH == otherArch {
		otherOS, otherArch = "darwin", "arm64"
	}
	for name, entry := range map[string]releasesig.File{
		"another platform's name for this platform": {Name: assetNameFor(componentNfltr, otherOS, otherArch), OS: runtime.GOOS, Arch: runtime.GOARCH},
		"this platform's name for another platform": {Name: assetName(componentNfltr), OS: otherOS, Arch: otherArch},
	} {
		t.Run(name, func(t *testing.T) {
			exe := installedNfltr(t, "v1.0.0")
			files := manifestRelease(t, releaseSeed, "v9.9.9", componentNfltr, []byte("other platform's binary"), entry)
			files["/nfltr/v9.9.9/"+assetName(componentNfltr)] = []byte("other platform's binary")
			serveRelease(t, files)
			var stdout, stderr bytes.Buffer
			rc := updateCmdIO([]string{"--apply"}, &stdout, &stderr, &http.Client{})
			assertRefused(t, exe, rc, stderr.String(), "the signed manifest lists")
		})
	}
}

// A manifest signed by a key past its not_after is refused.
func TestUpdateRefusesExpiredReleaseKey(t *testing.T) {
	exe := installedNfltr(t, "v1.0.0")
	serveReleaseTrusting(t, signedRelease(t, []byte("new"), releaseSeed), releasesig.Key{Pub: seedKey(releaseSeed), NotAfter: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)})
	var stdout, stderr bytes.Buffer
	rc := updateCmdIO([]string{"--apply"}, &stdout, &stderr, &http.Client{})
	assertRefused(t, exe, rc, stderr.String(), "expired after 2020-01-01")
}

func TestUpdateTrustsTheReleaseKeys(t *testing.T) {
	if len(releasesig.TrustedKeys()) == 0 {
		t.Fatal("nfltr update trusts no release key")
	}
}
