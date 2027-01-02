// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
)

// projectDir is a project's directory as people share one: secrets in dot
// files, and links, one out of it and one within it.
func projectDir(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "outside.txt")
	dir := t.TempDir()
	for name, body := range map[string]string{
		out:                               "outside",
		filepath.Join(dir, "app.js"):      "code",
		filepath.Join(dir, ".env"):        "PASSWORD=1",
		filepath.Join(dir, ".git/config"): "[core]",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for link, to := range map[string]string{"out.txt": out, "outdir": filepath.Dir(out), "in.js": "app.js"} {
		if err := os.Symlink(to, filepath.Join(dir, link)); err != nil {
			t.Skip("no symbolic links here: ", err)
		}
	}
	return dir
}

func getFrom(h http.Handler, path string) (int, string) {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://site"+path, nil))
	return w.Code, w.Body.String()
}

// A shared directory gives neither its dot files nor what its links lead
// to outside it; --dotfiles gives the first.
func TestASharedDirectoryKeepsItsDotFilesAndStaysInside(t *testing.T) {
	t.Parallel()
	dir := projectDir(t)
	h, all := staticDirHandler(dir, false), staticDirHandler(dir, true)
	for path, want := range map[string]struct{ code, all int }{
		"/app.js":         {200, 200},
		"/in.js":          {200, 200},
		"/.env":           {404, 200},
		"/%2eenv":         {404, 200},
		"/.git/config":    {404, 200},
		"/.git/":          {404, 200},
		"/out.txt":        {404, 404},
		"/outdir/":        {404, 404},
		"/outdir/outside": {404, 404},
	} {
		if code, body := getFrom(h, path); code != want.code {
			t.Errorf("%s: %d %q, want %d", path, code, body, want.code)
		}
		if code, body := getFrom(all, path); code != want.all {
			t.Errorf("%s with --dotfiles: %d %q, want %d", path, code, body, want.all)
		}
	}
	if _, list := getFrom(h, "/"); !strings.Contains(list, "app.js") || strings.Contains(list, ".env") || strings.Contains(list, ".git") {
		t.Errorf("the listing: %s", list)
	}
	if _, list := getFrom(all, "/"); !strings.Contains(list, ".env") {
		t.Errorf("the listing with --dotfiles: %s", list)
	}
}

// The start line says what is served and names the flag; the flag without a
// directory is refused.
func TestDotFilesFlag(t *testing.T) {
	machinetest.EnrolledGuard(t) //serial: sets the process's environment
	dir := t.TempDir()
	if s := servedFiles(dir, false); !strings.Contains(s, dir) || !strings.Contains(s, "--dotfiles") {
		t.Errorf("the start line: %q", s)
	}
	cfg, err := ParseHTTPArgs([]string{"--dotfiles", dir}, io.Discard)
	if err != nil || !cfg.DotFiles {
		t.Errorf("--dotfiles %s: %v", dir, err)
	}
	if _, err := ParseHTTPArgs([]string{"--dotfiles", "3000"}, io.Discard); err == nil || !strings.Contains(err.Error(), "nfltr http ./public --dotfiles") {
		t.Errorf("--dotfiles without a directory: %v", err)
	}
}
