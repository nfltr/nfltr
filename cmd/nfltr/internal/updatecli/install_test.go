// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package updatecli

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/internal/platform/releasesig"
)

// Install puts a signed release that is new enough where nothing is, and
// leaves nothing, not even a part, for any other.
func TestInstallPutsOnlyASignedRelease(t *testing.T) {
	//serial: replaces package variables
	binary := []byte("nfltr v2.1.149")
	release := func(version string, seed []byte) map[string][]byte {
		return manifestRelease(t, seed, version, componentNfltr, binary, releasesig.File{Name: assetName(componentNfltr), OS: runtime.GOOS, Arch: runtime.GOARCH})
	}
	other := bytes.Repeat([]byte{9}, 32)
	good := release("v2.1.149", releaseSeed)
	unsigned, tampered := release("v2.1.149", releaseSeed), release("v2.1.149", releaseSeed)
	for name := range unsigned {
		if strings.HasSuffix(name, releasesig.ManifestSigFile) {
			delete(unsigned, name)
		}
	}
	for name := range tampered {
		if strings.HasSuffix(name, assetName(componentNfltr)) {
			tampered[name] = []byte("another program")
		}
	}
	for _, c := range []struct {
		name  string
		files map[string][]byte
		want  string // "" it is installed
	}{
		{"signed", good, ""},
		{"newer", release("v2.2.0", releaseSeed), ""},
		{"unsigned", unsigned, "not signed"},
		{"another key", release("v2.1.149", other), "signature check failed"},
		{"older", release("v2.1.148", releaseSeed), "v2.1.149 or newer is needed"},
		{"another program", tampered, "checksum mismatch"},
		{"nothing there", nil, "no release manifest"},
	} {
		t.Run(c.name, func(t *testing.T) {
			serveRelease(t, c.files)
			path := filepath.Join(t.TempDir(), "bin", "nfltr")
			err := Install(&http.Client{}, path, "v2.1.149")
			got, rerr := os.ReadFile(path)
			if c.want == "" {
				fi, serr := os.Stat(path)
				if err != nil || rerr != nil || !bytes.Equal(got, binary) || serr != nil || fi.Mode().Perm() != 0o755 {
					t.Fatalf("%v %v %q", err, rerr, got)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
			if es, _ := os.ReadDir(filepath.Dir(path)); len(es) != 0 {
				t.Fatalf("left %v", es)
			}
		})
	}
}

// A file that is there stays, whatever it is; a full disk is told as one.
func TestInstallReplacesNothing(t *testing.T) {
	//serial: replaces package variables
	serveRelease(t, manifestRelease(t, releaseSeed, "v2.2.0", componentNfltr, []byte("new"), releasesig.File{Name: assetName(componentNfltr), OS: runtime.GOOS, Arch: runtime.GOARCH}))
	path := filepath.Join(t.TempDir(), "nfltr")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Install(&http.Client{}, path, "v2.1.149"); !errors.Is(err, ErrInstalled) {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "old" {
		t.Fatalf("replaced: %q", b)
	}
	updateReplaceExecutable = func(path string, perm os.FileMode, fill func(io.Writer) error) error { return fill(fullDisk{}) }
	t.Cleanup(func() { updateReplaceExecutable = atomicfile.WriteFrom })
	if err := Install(&http.Client{}, path+"2", "v2.1.149"); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("a full disk: %v", err)
	}
}

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, syscall.ENOSPC }
