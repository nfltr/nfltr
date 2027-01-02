// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"cmp"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
)

// A client that resumes a download asks for a part of it (Range), by the bytes
// that it has: those of a page that was rewritten on its way are not the
// service's. So such a page comes whole again, whatever the service answers, and
// says that it has no parts. A part of any other file arrives as the service
// sent it, byte for byte.
func TestARewrittenPageIsNeverAnsweredInParts(t *testing.T) {
	t.Parallel()
	const plain = `{"self":"https://example.org/items/1","note":"no link of the service"}`
	files := map[string]struct{ kind, body string }{
		"plain.json":  {"application/json", plain},
		"film.bin":    {"application/octet-stream", ""}, // linked, below
		"coded.html":  {"text/html", ""},
		"export.json": {"application/json", ""},
		"page.html":   {"text/html", ""},
		"long.html":   {"text/html", ""},
	}
	var asked atomic.Int32
	mux := http.NewServeMux()
	backend := httptest.NewServer(mux)
	t.Cleanup(backend.Close)
	link := fmt.Sprintf(`<a href="%s/items/1">1</a> <a href="%s/items/2">2</a> the end`, backend.URL, backend.URL)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		name := r.URL.Path[1:]
		f := files[name]
		body := io.ReadSeeker(strings.NewReader(cmp.Or(f.body, link)))
		if name == "long.html" { // more than is rewritten
			body = io.NewSectionReader(longPage(link), 0, maxRewriteBody+1000)
		}
		if name == "coded.html" {
			w.Header().Set("Content-Encoding", "br")
		}
		w.Header().Set("Content-Type", f.kind)
		w.Header().Set("ETag", `"1"`)
		http.ServeContent(w, r, name, time.Unix(1, 0), body)
	})
	rewritten := `<a href="/items/1">1</a> <a href="/items/2">2</a> the end`
	client := newBackendClient(Config{RequestTimeout: 30})
	ways := map[string]func(name string, h http.Header) (int, http.Header, string){
		"link session": func(name string, h http.Header) (int, http.Header, string) {
			th, err := NewTunnelHandler(Config{AgentID: "a", Routes: []Route{{Backend: backend.URL}}, Logger: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodGet, "http://app.share.example/"+name, nil)
			r.Header = h.Clone()
			w := httptest.NewRecorder()
			th.ServeHTTP(w, r)
			return w.Code, w.Header(), w.Body.String()
		},
		"stream": func(name string, h http.Header) (int, http.Header, string) {
			msg := newTestProxyRequest(http.MethodGet, name)
			for k, v := range h {
				msg.Request.Headers[k] = &pb.HeaderValueList{HeaderValues: v}
			}
			fwd := resolvedForward{targetBase: backend.URL, strippedPath: name, client: client}
			resp, err := forwardRequest(t.Context(), client, msg, fwd, "a", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close() //nolint:errcheck
			var code int
			got, body := http.Header{}, strings.Builder{}
			if _, err := sendResponse(t.Context(), func(m *pb.HTTPProxyResponse) error {
				if code == 0 {
					code = int(m.Response.StatusCode)
					for k, v := range m.Response.Headers {
						got[k] = v.HeaderValues
					}
				}
				body.Write(m.Response.Payload)
				return nil
			}, resp, msg, fwd, nil); err != nil {
				t.Fatal(err)
			}
			return code, got, body.String()
		},
	}
	for way, get := range ways {
		for _, ask := range []http.Header{
			{"Range": {"bytes=2-"}},
			{"Range": {"bytes=2-"}, "If-Range": {`"1"`}},
			{"Range": {"bytes=2-5,8-9"}},
		} {
			for _, name := range []string{"export.json", "page.html"} {
				code, h, body := get(name, ask)
				if code != http.StatusOK || body != rewritten || h.Get("Content-Range") != "" || h.Get("Accept-Ranges") != "none" {
					t.Errorf("%s, %s, %v: %d %v %q, want the whole page", way, name, ask, code, h, body)
				}
			}
			for _, name := range []string{"plain.json", "film.bin", "coded.html", "long.html"} {
				if name == "long.html" && (len(ask) > 1 || strings.Contains(ask.Get("Range"), ",")) {
					continue // 32 MiB: once each way
				}
				req, _ := http.NewRequest(http.MethodGet, backend.URL+"/"+name, nil)
				req.Header = ask.Clone()
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				want, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || resp.StatusCode != http.StatusPartialContent {
					t.Fatalf("%s: %d, %v: the test shows nothing", name, resp.StatusCode, err)
				}
				code, h, body := get(name, ask)
				if multi := ask.Get("Range") == "bytes=2-5,8-9"; multi { // a boundary of its own each time
					if code != http.StatusPartialContent || len(body) != len(want) {
						t.Errorf("%s, %s, %v: %d, %d bytes, want 206 and %d", way, name, ask, code, len(body), len(want))
					}
				} else if code != http.StatusPartialContent || body != string(want) || h.Get("Content-Range") != resp.Header.Get("Content-Range") || h.Get("Accept-Ranges") != "bytes" {
					t.Errorf("%s, %s, %v: %d %v, %d bytes, want the service's part", way, name, ask, code, h, len(body))
				}
			}
		}
	}

	// a file that is no page is not asked for twice
	before := asked.Load()
	ways["link session"]("film.bin", http.Header{"Range": {"bytes=2-"}})
	if n := asked.Load() - before; n != 1 {
		t.Errorf("a part of a file took %d requests", n)
	}
}

// longPage is a page of any length that starts with s.
type longPage string

func (l longPage) ReadAt(b []byte, off int64) (int, error) {
	for i := range b {
		if b[i] = ' '; off+int64(i) < int64(len(l)) {
			b[i] = l[off+int64(i)]
		}
	}
	return len(b), nil
}

// With no room to rewrite the page, it is not known whether it would be: it comes
// whole, as it is.
func TestAPartOfAPageWithNoRoomToRewrite(t *testing.T) {
	t.Parallel()
	const page = `<a href="https://example.org/">1</a>`
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		http.ServeContent(w, r, "p.html", time.Unix(1, 0), strings.NewReader(page))
	}))
	t.Cleanup(backend.Close)
	rb := newRewriteBudget()
	if !rb.small.take("another", maxSmallRewrites) {
		t.Fatal("no budget to use up")
	}
	th, err := NewTunnelHandler(Config{AgentID: "a", Routes: []Route{{Backend: backend.URL}}, Logger: slog.New(slog.DiscardHandler), rewrites: rb})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "http://app.share.example/p.html", nil)
	r.Header.Set("Range", "bytes=2-")
	w := httptest.NewRecorder()
	th.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Body.String() != page || w.Header().Get("Accept-Ranges") != "none" {
		t.Errorf("%d %v %q", w.Code, w.Header(), w.Body.String())
	}
}

// A whole body whose links were rewritten says that it has no parts, and a
// compressed body goes on byte for byte.
func TestWhatIsRewrittenHasNoPartsAndCompressedBodiesStay(t *testing.T) {
	t.Parallel()
	var link string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Accept-Ranges", "bytes")
		switch r.URL.Path {
		case "/compressed": // stands for a coding the agent did not ask for
			w.Header().Set("Content-Encoding", "br")
			_, _ = io.WriteString(w, link)
		case "/link":
			_, _ = io.WriteString(w, link)
		default:
			_, _ = io.WriteString(w, "{}")
		}
	}))
	t.Cleanup(backend.Close)
	link = `{"self":"` + backend.URL + `/items/1"}`
	h, err := NewTunnelHandler(Config{AgentID: "a", Routes: []Route{{Backend: backend.URL}}, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]struct{ ranges, body string }{
		"/link":       {"none", `{"self":"/items/1"}`},
		"/plain":      {"bytes", "{}"},
		"/compressed": {"bytes", link},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://app.share.example"+path, nil))
		if got := w.Header().Get("Accept-Ranges"); got != want.ranges || w.Body.String() != want.body {
			t.Errorf("%s: Accept-Ranges %q, body %q, want %q and %q", path, got, w.Body.String(), want.ranges, want.body)
		}
	}
}

// A page keeps the policy it names in a <meta>, with the service's own
// origin as 'self'.
func TestAPageKeepsItsMetaPolicy(t *testing.T) {
	t.Parallel()
	const page = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src http://localhost:3000">`
	const want = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src &#39;self&#39;">`
	if got := string(rewriteLocalURLs([]byte(page), "http://localhost:3000", "", "")); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}
