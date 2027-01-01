// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

// Directory targets: `nfltr http ./public` (and http: ./public for a
// service of nfltr up) serve a local directory from the agent process. Each
// directory gets an in-process file server on a loopback port, which its
// route then proxies like any local service, so every routing, service and
// share path stays the one for local services.

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/localendpoint"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

// dirScheme marks a directory target in a route.
const dirScheme = "file://"

// StaticHeader is set on every response a directory target serves, so a
// check can tell the agent's file server answered.
const StaticHeader = "X-Nfltr-Static"

// dirTarget returns the directory target for arg: a path starting with /,
// ./ or ../ (or a file:// URL), as file://<absolute path>.
func dirTarget(arg string) (string, bool) {
	p, isURL := strings.CutPrefix(arg, dirScheme)
	if !isURL && !strings.HasPrefix(arg, "/") && !strings.HasPrefix(arg, "./") && !strings.HasPrefix(arg, "../") && arg != "." && arg != ".." {
		return "", false
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", false
	}
	return dirScheme + abs, true
}

// checkDirTarget refuses a directory target that is not a directory.
func checkDirTarget(target string) error {
	dir, ok := strings.CutPrefix(target, dirScheme)
	if !ok {
		return nil
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return nil
}

// staticDirHandler serves dir: index.html for a directory, <path>.html for
// an extensionless path that has one (/docs/nodes serves docs/nodes.html),
// and Cache-Control: no-cache, so a browser revalidates (Last-Modified)
// and sees a new deploy at once. The directory is resolved per request,
// so swapping a symlink to it publishes a new version atomically.
//
// A directory with a 404.html at its root is a site: a missing path, or a
// directory without an index.html (no listing), answers that page with 404.
//
// A link that leads out of the directory is not followed, and a name that
// starts with a dot (.env, .git) is missing unless dotFiles.
func staticDirHandler(dir string, dotFiles bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(StaticHeader, "1")
		w.Header().Set("Cache-Control", "no-cache")
		root, err := os.OpenRoot(dir)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer root.Close() //nolint:errcheck // read only
		files := publicFiles{http.FS(root.FS()), dotFiles}
		p := path.Clean("/" + r.URL.Path)
		if path.Ext(p) == "" && p != "/" && !strings.HasSuffix(r.URL.Path, "/") {
			if info, err := files.stat(p + ".html"); err == nil && info.Mode().IsRegular() {
				r = r.Clone(r.Context())
				r.URL.Path = p + ".html"
				r.URL.RawPath = ""
				p = r.URL.Path
			}
		}
		if page, err := root.ReadFile("404.html"); err == nil && !files.servable(p) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write(page)
			return
		}
		http.FileServer(files).ServeHTTP(w, r)
	})
}

// publicFiles is a directory's files less those it does not serve.
type publicFiles struct {
	http.FileSystem
	dotFiles bool
}

func (p publicFiles) Open(name string) (http.File, error) {
	if !p.dotFiles && slices.ContainsFunc(strings.Split(name, "/"), hidden) {
		return nil, fs.ErrNotExist
	}
	f, err := p.FileSystem.Open(name)
	if err != nil { // also a link out of the directory
		return nil, fs.ErrNotExist
	}
	return listed{f, p.dotFiles}, nil
}

func (p publicFiles) stat(name string) (fs.FileInfo, error) {
	f, err := p.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read only
	return f.Stat()
}

// servable reports whether name is a file, or a directory with an index.html.
func (p publicFiles) servable(name string) bool {
	info, err := p.stat(name)
	if err == nil && info.IsDir() {
		info, err = p.stat(path.Join(name, "index.html")) // nosemgrep: use-filepath-join -- a path of the served root, which takes slashes on every system
	}
	return err == nil && info.Mode().IsRegular()
}

// hidden reports whether name starts with a dot, or may be the short name
// Windows gives such a file (GIT~1).
func hidden(name string) bool {
	return strings.HasPrefix(name, ".") || runtime.GOOS == "windows" && strings.Contains(name, "~")
}

// listed is a file whose listing, when a directory, names no hidden file.
type listed struct {
	http.File
	dotFiles bool
}

func (l listed) Readdir(n int) ([]fs.FileInfo, error) {
	infos, err := l.File.Readdir(n)
	if !l.dotFiles {
		infos = slices.DeleteFunc(infos, func(i fs.FileInfo) bool { return hidden(i.Name()) })
	}
	return infos, err
}

// servedFiles says what of dir is served.
func servedFiles(dir string, dotFiles bool) string {
	if dotFiles {
		return dir + " (every file in it, names starting with a dot too)"
	}
	return dir + " (every file in it but names starting with a dot; --dotfiles serves those too)"
}

// serveDirTargets starts a file server for every directory target in
// cfg.Routes and cfg.Services and points them at it. restore stops the
// servers and puts the targets back.
func serveDirTargets(cfg *Config) (restore func(), err error) {
	routes, services := cfg.Routes, cfg.Services
	var servers []*http.Server
	restore = func() {
		for _, s := range servers {
			_ = s.Close()
		}
		cfg.Routes, cfg.Services = routes, services
	}
	local := func(target string, dotFiles bool) (string, error) {
		dir, ok := strings.CutPrefix(target, dirScheme)
		if !ok {
			return target, nil
		}
		if err := checkDirTarget(target); err != nil {
			return "", err
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return "", fmt.Errorf("serve %s: %w", dir, err)
		}
		srv := &http.Server{Handler: localendpoint.OwnHost(staticDirHandler(dir, dotFiles)), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, srv)
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("file server for %s: %v", dir, err)
			}
		}()
		log.Printf("  directory:    %s", servedFiles(dir, dotFiles))
		return "http://" + ln.Addr().String(), nil
	}
	if len(services) > 0 {
		cfg.Services = append([]ServiceSpec(nil), services...)
		for i, s := range cfg.Services {
			if s.Kind != agentservices.HTTP {
				continue
			}
			if cfg.Services[i].Target, err = local(s.Target, s.DotFiles); err != nil {
				restore()
				return nil, err
			}
		}
	}
	entries := strings.Split(routes, ",")
	for i, e := range entries {
		if at := strings.Index(e, dirScheme); at >= 0 {
			target, err := local(strings.TrimSpace(e[at:]), cfg.DotFiles)
			if err != nil {
				restore()
				return nil, err
			}
			entries[i] = e[:at] + target
		}
	}
	cfg.Routes = strings.Join(entries, ",")
	return restore, nil
}
