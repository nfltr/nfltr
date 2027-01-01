// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/capture"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/proto/pb"
)

// What nfltr http does with a request, kept when its own agent loop gave
// way to the relay SDK's (the deletion audit): routes, the identity
// and forwarding headers the backend sees, link and Location rewriting,
// --allow-path, --basic-auth with its session cookie, --record. Each case
// runs through Run against a relay stand-in (the ConnectHTTP stream); the
// same cases pass on the loop it replaced.
func TestHTTPTunnelBehaviourKept(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<a href="/next">n</a>`)
		case "/go":
			w.Header().Set("Location", "http://"+r.Host+"/there")
			w.WriteHeader(http.StatusFound)
		default:
			_, _ = io.WriteString(w, r.Method+" "+r.URL.RequestURI()+" id="+r.Header.Get("X-Tunnel-Agent-Id")+" xff="+r.Header.Get("X-Forwarded-For")+" body="+string(body))
		}
	}))
	defer backend.Close()

	record := filepath.Join(t.TempDir(), "capture.json")
	fleet := &replicaFleet{}
	relay := fleet.start(t, "a")
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	connected := make(chan string, 1)
	cfg := &Config{Server: relay.addr, AgentID: "web", Routes: backend.URL + ",app=" + backend.URL,
		Retries: 3, RetryWait: 1, Timeout: 5, HealthAddr: "127.0.0.1:0",
		AllowPaths: []string{"/ok", "/app", "/page", "/go"}, BasicAuth: "u:p", Record: true, RecordFile: record,
		OnConnected: func(id string) { connected <- id }}
	go func() { runDone <- Run(ctx, cfg) }()
	select {
	case id := <-connected:
		if id != "owner.web" {
			t.Fatalf("OnConnected with %q, want the relay-resolved owner.web", id)
		}
	case <-stalltest.After(10 * time.Second):
		t.Fatal("not connected")
	}

	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("u:p"))
	var cookie string
	for _, c := range []struct {
		name, method, url, body string
		header                  map[string]string
		code                    int
		want                    string // the response body, or a header "Name: value"
	}{
		{"no credentials", "GET", "ok", "", nil, 401, "Www-Authenticate: Basic realm=\"nfltr\""},
		{"credentials", "POST", "ok?q=1", "hi", map[string]string{"Authorization": auth, "X-Forwarded-For": "203.0.113.7"}, 200, "POST /ok?q=1 id=owner.web xff=203.0.113.7 body=hi"},
		{"session cookie", "GET", "ok", "", map[string]string{"Cookie": "<cookie>"}, 200, "GET /ok id=owner.web xff= body="},
		{"prefix route", "GET", "app/ok", "", map[string]string{"Authorization": auth}, 200, "GET /ok id=owner.web xff= body="},
		{"outside --allow-path", "GET", "secret", "", map[string]string{"Authorization": auth}, 404, "not found"},
		{"dot segments", "GET", "ok/../secret", "", map[string]string{"Authorization": auth}, 404, "not found"},
		{"root-relative links under a prefix", "GET", "app/page", "", map[string]string{"Authorization": auth}, 200, `<a href="/app/next">n</a>`},
		{"Location", "GET", "go", "", map[string]string{"Authorization": auth}, 302, "Location: /there"},
	} {
		req := &pb.HTTPRequest{TransactionId: "t-" + c.name, Method: c.method, Url: c.url, Payload: []byte(c.body), Headers: map[string]*pb.HeaderValueList{}}
		for k, v := range c.header {
			if v == "<cookie>" {
				v = cookie
			}
			req.Headers[k] = &pb.HeaderValueList{HeaderValues: []string{v}}
		}
		resp, err := fleet.do(req)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if int(resp.GetStatusCode()) != c.code {
			t.Errorf("%s: status %d, want %d (%q)", c.name, resp.GetStatusCode(), c.code, resp.GetPayload())
		}
		if name, value, isHeader := strings.Cut(c.want, ": "); isHeader && !strings.Contains(name, " ") {
			if got := resp.GetHeaders()[name].GetHeaderValues(); len(got) == 0 || got[0] != value {
				t.Errorf("%s: %s %v, want %q", c.name, name, got, value)
			}
		} else if string(resp.GetPayload()) != c.want {
			t.Errorf("%s: %q, want %q", c.name, resp.GetPayload(), c.want)
		}
		if set := resp.GetHeaders()["Set-Cookie"].GetHeaderValues(); len(set) > 0 {
			cookie, _, _ = strings.Cut(set[0], ";")
		}
	}
	if cookie == "" {
		t.Error("valid credentials got no session cookie")
	}

	cancel()
	select {
	case <-runDone:
	case <-stalltest.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
	raw, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	var got []capture.CapturedExchange
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("--record file: %v\n%s", err, raw)
	}
	var posted *capture.CapturedExchange
	for i := range got {
		if got[i].Method == "POST" {
			posted = &got[i]
		}
	}
	if posted == nil || posted.URL != "ok?q=1" || posted.StatusCode != 200 || posted.RequestBody != "hi" || posted.ID != "t-credentials" {
		t.Fatalf("--record: the POST is %+v (all: %+v)", posted, got)
	}
}

// do sends one request to the agent and returns its (single-message)
// response.
func (f *replicaFleet) do(req *pb.HTTPRequest) (*pb.HTTPResponse, error) {
	ch := make(chan *pb.HTTPResponse, 1)
	f.mu.Lock()
	c := f.own
	c.pending[req.TransactionId] = ch
	err := c.send(&pb.HTTPProxyRequest{Request: req, Timestamps: &pb.Timestamps{}})
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	select {
	case r := <-ch:
		return r, nil
	case <-stalltest.After(5 * time.Second):
		return nil, context.DeadlineExceeded
	}
}

// TestHTTPTunnelFiltersOnLinkSessions: the same filters hold for requests
// that come on link sessions (served by the SDK's tunnel handler), the
// relay's way to reach agents that take them.
func TestHTTPTunnelFiltersOnLinkSessions(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "backend "+r.URL.RequestURI()+" id="+r.Header.Get("X-Tunnel-Agent-Id"))
	}))
	defer backend.Close()
	cfg := &Config{AllowPaths: []string{"/ok"}, BasicAuth: "u:p"}
	tr, err := newTunnelTransport(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.close()
	fleet := &replicaFleet{}
	relay := fleet.start(t, "a")
	handler := make(chan http.Handler, 1)
	a := agent.New(agent.Config{ServerAddr: relay.addr, AgentID: "web", Retries: 1, Routes: []agent.Route{{Backend: backend.URL}}},
		agent.WithBackendTransport(tr.wrap),
		agent.WithConnected(func(c agent.Connection) (*agent.Tunnel, error) { handler <- c.HTTP; return nil, nil }))
	if err := a.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	srv := httptest.NewServer(<-handler)
	defer srv.Close()
	get := func(path string, header ...string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		for i := 0; i+1 < len(header); i += 2 {
			req.Header.Set(header[i], header[i+1])
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	read := func(r *http.Response) string { b, _ := io.ReadAll(r.Body); _ = r.Body.Close(); return string(b) }
	if r := get("/ok"); r.StatusCode != 401 || r.Header.Get("Www-Authenticate") == "" {
		t.Fatalf("no credentials: %d %v", r.StatusCode, r.Header)
	}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("u:p"))
	r := get("/ok?q=1", "Authorization", auth)
	if body := read(r); r.StatusCode != 200 || body != "backend /ok?q=1 id=owner.web" {
		t.Fatalf("credentials: %d %q", r.StatusCode, body)
	}
	cookie, _, _ := strings.Cut(r.Header.Get("Set-Cookie"), ";")
	if r := get("/ok", "Cookie", cookie); r.StatusCode != 200 {
		t.Fatalf("session cookie %q: %d", cookie, r.StatusCode)
	}
	if r := get("/secret", "Authorization", auth); r.StatusCode != 404 {
		t.Fatalf("outside --allow-path: %d", r.StatusCode)
	}
}
