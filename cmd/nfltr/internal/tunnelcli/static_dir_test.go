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

	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

func writeSite(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{
		"index.html":             "<h1>home</h1>",
		"docs/guides/nodes.html": "<h1>nodes</h1>",
		"docs/doc.css":           "body{}",
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestStaticDirHandler(t *testing.T) {
	h := staticDirHandler(writeSite(t), false)
	for _, tc := range []struct {
		path string
		code int
		body string
	}{
		{"/", 200, "home"},
		{"/docs/guides/nodes", 200, "nodes"},
		{"/docs/guides/nodes.html", 200, "nodes"},
		{"/docs/doc.css", 200, "body{}"},
		{"/docs/guides/missing", 404, ""},
		{"/../../etc/passwd", 404, ""},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://site"+tc.path, nil))
		if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.body) {
			t.Errorf("%s: %d %q, want %d %q", tc.path, w.Code, w.Body.String(), tc.code, tc.body)
		}
		if w.Header().Get(StaticHeader) != "1" || tc.code == 200 && w.Header().Get("Cache-Control") != "no-cache" {
			t.Errorf("%s: headers %v", tc.path, w.Header())
		}
	}

	// With a 404.html the directory is a site: its 404 page for a missing
	// path or an index-less directory (no listing), files as before.
	dir := writeSite(t)
	if err := os.WriteFile(filepath.Join(dir, "404.html"), []byte("<title>not here</title>"), 0o644); err != nil {
		t.Fatal(err)
	}
	h = staticDirHandler(dir, false)
	for path, want := range map[string]int{"/docs/guides/missing": 404, "/docs/guides/": 404, "/docs/guides": 404, "/nope.css": 404, "/": 200, "/docs/guides/nodes": 200, "/docs/doc.css": 200} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://site"+path, nil))
		if w.Code != want || want == 404 && (!strings.Contains(w.Body.String(), "not here") || w.Header().Get("Content-Type") != "text/html; charset=utf-8") {
			t.Errorf("site %s: %d %q, want %d", path, w.Code, w.Body.String(), want)
		}
	}
}

func TestDirTargets(t *testing.T) {
	dir := writeSite(t)
	for arg, want := range map[string]bool{"./public": true, "/srv/site": true, "../x": true, "file:///srv/site": true, "8080": false, "myapp:3000": false, "http://localhost:3000": false} {
		if _, got := dirTarget(arg); got != want {
			t.Errorf("dirTarget(%q) = %v, want %v", arg, got, want)
		}
	}
	machinetest.EnrolledGuard(t)
	cfg, err := ParseHTTPArgs([]string{"--mode", "inspectable", dir}, io.Discard)
	if err != nil || cfg.Routes != dirScheme+dir {
		t.Fatalf("nfltr http <dir>: %v routes %q", err, cfg.Routes)
	}
	if _, err := ParseHTTPArgs([]string{filepath.Join(dir, "index.html")}, io.Discard); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("a file target: %v", err)
	}

	// Run's rewrite: every directory target (a route, a service) becomes a
	// loopback file server; restore stops them and puts the targets back.
	cfg = &Config{Routes: dirScheme + dir + ",api=http://localhost:9", Services: []ServiceSpec{
		{Name: "orch", Kind: agentservices.HTTP, Target: dirScheme + dir},
		{Name: "db", Kind: agentservices.TCP, Target: "localhost:5432"},
	}}
	restore, err := serveDirTargets(cfg)
	if err != nil {
		t.Fatal(err)
	}
	def, _, _ := strings.Cut(cfg.Routes, ",")
	for _, u := range []string{def, cfg.Services[0].Target} {
		resp, err := http.Get(u + "/docs/guides/nodes")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != "<h1>nodes</h1>" {
			t.Fatalf("%s: %d %q", u, resp.StatusCode, body)
		}
	}
	if !strings.HasSuffix(cfg.Routes, ",api=http://localhost:9") || cfg.Services[1].Target != "localhost:5432" {
		t.Fatalf("other targets changed: %q %+v", cfg.Routes, cfg.Services)
	}
	served := cfg.Services[0].Target
	restore()
	if cfg.Routes != dirScheme+dir+",api=http://localhost:9" || cfg.Services[0].Target != dirScheme+dir {
		t.Fatalf("not restored: %q %+v", cfg.Routes, cfg.Services)
	}
	if _, err := http.Get(served); err == nil {
		t.Fatal("file server still up after restore")
	}
}
