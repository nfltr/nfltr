// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// testapps starts multiple local HTTP servers that simulate different kinds of
// web applications, each presenting a different URL-rewriting challenge for the
// HTTP agent (nfltr http).
//
// Ports:
//
//	:9001 — Absolute URLs (like Fossil: <base href>, absolute links)
//	:9002 — CSP headers (Content-Security-Policy with localhost origins)
//	:9003 — Redirect chains (302 with absolute Location headers)
//	:9004 — Mixed content (JS/CSS with embedded http://localhost refs)
//	:9005 — SSE stream (event-stream with localhost endpoint refs)
//	:9006 — JSON API (HAL/HATEOAS with localhost self-links)
//	:9007 — Large files (download/upload for chunking tests)
//
// Run:
//
//	go run ./cmd/nfltr/testapps/
//
// Then point an agent at any port:
//
//	nfltr http 9001
package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"sync"
)

func main() {
	host := envOr("HOST", "localhost")
	apps := []struct {
		port string
		name string
		mux  *http.ServeMux
	}{
		{"9001", "absolute-urls", absoluteURLApp(host, "9001")},
		{"9002", "csp-headers", cspHeaderApp(host, "9002")},
		{"9003", "redirects", redirectApp(host, "9003")},
		{"9004", "mixed-content", mixedContentApp(host, "9004")},
		{"9005", "sse-stream", sseApp(host, "9005")},
		{"9006", "json-api", jsonAPIApp(host, "9006")},
		{"9007", "large-files", largeFileApp()},
	}
	var wg sync.WaitGroup
	for _, app := range apps {
		wg.Add(1)
		go func(port, name string, handler http.Handler) {
			defer wg.Done()
			addr := ":" + port
			log.Printf("%-16s listening on %s", name, addr)
			if err := http.ListenAndServe(addr, handler); err != nil {
				log.Printf("%-16s error: %v", name, err)
				os.Exit(1)
			}
		}(app.port, app.name, app.mux)
	}
	log.Println("All test apps started. Press Ctrl+C to stop.")
	wg.Wait()
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// --- App 1: Absolute URLs (Fossil-like) ---
func absoluteURLApp(host, port string) *http.ServeMux {
	origin := fmt.Sprintf("http://%s:%s", host, port)
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, origin+"/home", http.StatusFound)
	})

	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html><head>
<meta charset="UTF-8">
<base href="%s/home">
<meta http-equiv="Content-Security-Policy" content="default-src 'self' data:; script-src 'self' 'nonce-abc123'; style-src 'self' 'unsafe-inline'">
<title>Test: Absolute URLs</title>
<link rel="stylesheet" href="/style.css" type="text/css">
</head><body>
<h1>Absolute URL Test App</h1>
<p>Simulates Fossil-like behavior with absolute URLs.</p>
<nav>
  <a href="%s/home">Home</a> |
  <a href="%s/about">About</a> |
  <a href="%s/timeline">Timeline</a>
</nav>
<div class="logo"><a href="%s"><img src="/logo.png" alt="Logo"></a></div>
<p>All links above should become relative when served through the tunnel.</p>
</body></html>`, origin, origin, origin, origin, origin)
	})

	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html><head><base href="%s/about"><title>About</title></head>
<body><h1>About</h1><p><a href="%s/home">Home</a></p></body></html>`, origin, origin)
	})

	mux.HandleFunc("/style.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		_, _ = fmt.Fprintf(w, "body { font-family: sans-serif; margin: 2em; }\n/* bg: url(%s/images/bg.png); */\n", origin)
	})

	mux.HandleFunc("/logo.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
			0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
			0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
			0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
			0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41,
			0x54, 0x78, 0x9c, 0x62, 0x00, 0x00, 0x00, 0x02,
			0x00, 0x01, 0xe5, 0x27, 0xde, 0xfc, 0x00, 0x00,
			0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42,
			0x60, 0x82})
	})

	mux.HandleFunc("/timeline", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html><head><base href="%s/timeline"><title>Timeline</title></head>
<body><h1>Timeline</h1><p><a href="%s/home">Home</a></p></body></html>`, origin, origin)
	})

	return mux
}

// --- App 2: CSP Headers ---
func cspHeaderApp(host, port string) *http.ServeMux {
	origin := fmt.Sprintf("http://%s:%s", host, port)
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy",
			fmt.Sprintf("default-src 'self' %s; script-src 'self' %s; style-src 'self' 'unsafe-inline' %s; img-src * data:", origin, origin, origin))
		w.Header().Set("Content-Security-Policy-Report-Only",
			fmt.Sprintf("default-src 'self' %s; report-uri %s/csp-report", origin, origin))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html><head><title>CSP Header Test</title></head>
<body>
<h1>CSP Header Test App</h1>
<p>Sets CSP and CSP-Report-Only headers referencing <code>%s</code>.</p>
<p>Tunnel-agent should name that origin 'self' in these headers.</p>
<script>document.write('<p>JS executed OK</p>')</script>
<style>body { font-family: monospace; margin: 2em; background: #f0f0f0; }</style>
</body></html>`, origin)
	})

	return mux
}

// --- App 3: Redirect Chains ---
func redirectApp(host, port string) *http.ServeMux {
	origin := fmt.Sprintf("http://%s:%s", host, port)
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, origin+"/step1", http.StatusFound)
	})
	mux.HandleFunc("/step1", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, origin+"/step2", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/step2", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, origin+"/step3", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/step3", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html><head><title>Redirect Done</title></head>
<body>
<h1>Redirect Chain Complete!</h1>
<p>/ -> /step1 (302) -> /step2 (301) -> /step3 (307) -> here</p>
<p>If rewriting works, you never left the proxy domain.</p>
<p><a href="%s/">Start over</a></p>
</body></html>`, origin)
	})

	return mux
}

// --- App 4: Mixed Content (JS/CSS with embedded localhost URLs) ---
func mixedContentApp(host, port string) *http.ServeMux {
	origin := fmt.Sprintf("http://%s:%s", host, port)
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html><head>
<title>Mixed Content Test</title>
<link rel="stylesheet" href="/app.css">
<script src="/app.js" defer></script>
</head><body>
<h1>Mixed Content Test App</h1>
<p>JS and CSS reference <code>%s</code> internally.</p>
<div id="api-result">Loading...</div>
</body></html>`, origin)
	})

	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = fmt.Fprintf(w, `const API_BASE = "%s/api";
const WS_URL = "ws://%s:%s/ws";
async function fetchData() {
    try {
        const resp = await fetch(API_BASE + "/data");
        const data = await resp.json();
        document.getElementById("api-result").textContent = JSON.stringify(data);
    } catch(e) {
        document.getElementById("api-result").textContent = "Error: " + e.message;
    }
}
fetchData();
`, origin, host, port)
	})

	mux.HandleFunc("/app.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		_, _ = fmt.Fprintf(w, "body { font-family: Arial, sans-serif; margin: 2em; background: url('%s/images/bg.svg') no-repeat; }\n#api-result { padding: 1em; background: #e8e8e8; font-family: monospace; }\n", origin)
	})

	mux.HandleFunc("/api/data", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok",
			"self":   origin + "/api/data",
			"next":   origin + "/api/data?page=2",
		})
	})

	return mux
}

// --- App 5: SSE (Server-Sent Events) ---
func sseApp(host, port string) *http.ServeMux {
	origin := fmt.Sprintf("http://%s:%s", host, port)
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html><head><title>SSE Test</title></head>
<body>
<h1>Server-Sent Events Test</h1>
<div id="events"></div>
<script>
const src = new EventSource("%s/events");
const div = document.getElementById("events");
src.onmessage = function(e) {
    const p = document.createElement("p");
    p.textContent = e.data;
    div.appendChild(p);
};
src.onerror = function() {
    const p = document.createElement("p");
    p.textContent = "SSE error"; p.style.color = "red";
    div.appendChild(p);
};
</script>
</body></html>`, origin)
	})

	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming not supported", 500)
			return
		}
		for i := 1; i <= 5; i++ {
			_, _ = fmt.Fprintf(w, "data: Event %d from %s\n\n", i, origin)
			flusher.Flush()
			select {
			case <-r.Context().Done():
				return
			default:
			}
		}
	})

	return mux
}

// --- App 6: JSON API (HAL/HATEOAS self-links) ---
func jsonAPIApp(host, port string) *http.ServeMux {
	origin := fmt.Sprintf("http://%s:%s", host, port)
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html><head><title>JSON API Test</title></head>
<body>
<h1>JSON API Test App</h1>
<ul>
  <li><a href="%s/api/users">/api/users</a></li>
  <li><a href="%s/api/users/1">/api/users/1</a></li>
  <li><a href="%s/api/config">/api/config</a></li>
</ul>
</body></html>`, origin, origin, origin)
	})

	mux.HandleFunc("/api/users", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"_links": map[string]any{
				"self": origin + "/api/users",
				"next": origin + "/api/users?page=2",
			},
			"users": []map[string]any{
				{"id": 1, "name": "Alice", "self": origin + "/api/users/1"},
				{"id": 2, "name": "Bob", "self": origin + "/api/users/2"},
			},
		})
	})

	mux.HandleFunc("/api/users/1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": 1, "name": "Alice",
			"self":   origin + "/api/users/1",
			"avatar": origin + "/images/alice.png",
		})
	})

	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apiEndpoint":    origin + "/api",
			"wsEndpoint":     fmt.Sprintf("ws://%s:%s/ws", host, port),
			"uploadEndpoint": origin + "/api/upload",
		})
	})

	return mux
}

// --- App 7: Large File Download/Upload (chunking tests) ---
func largeFileApp() *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!DOCTYPE html><html><head><title>Large File Test</title></head>
<body>
<h1>Large File Chunking Test</h1>
<h2>Downloads (GET)</h2>
<ul>
  <li><a href="/download?size=1048576">1 MB</a></li>
  <li><a href="/download?size=5242880">5 MB</a></li>
  <li><a href="/download?size=10485760">10 MB</a></li>
  <li><a href="/download?size=52428800">50 MB</a></li>
</ul>
<h2>Upload (POST)</h2>
<form method="POST" action="/upload" enctype="multipart/form-data">
  <input type="file" name="file">
  <button type="submit">Upload</button>
</form>
</body></html>`)
	})

	// /download?size=N streams N bytes of random data as application/octet-stream.
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		sizeStr := r.URL.Query().Get("size")
		if sizeStr == "" {
			sizeStr = "5242880" // default 5 MB
		}
		size, err := strconv.ParseInt(sizeStr, 10, 64)
		if err != nil || size <= 0 {
			http.Error(w, "invalid size", http.StatusBadRequest)
			return
		}
		if size > 200*1024*1024 {
			http.Error(w, "max 200 MB", http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"test-%dMB.bin\"", size/(1024*1024)))
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.WriteHeader(http.StatusOK)

		buf := make([]byte, 64*1024)
		remaining := size
		for remaining > 0 {
			n := min(int64(len(buf)), remaining)
			rand.Read(buf[:n])
			written, err := w.Write(buf[:n])
			if err != nil {
				return
			}
			remaining -= int64(written)
		}
	})

	// /upload accepts a POST, reads the full body, reports the size.
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			http.Error(w, fmt.Sprintf("read error: %v", err), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":   "ok",
			"received": n,
		})
	})

	return mux
}
