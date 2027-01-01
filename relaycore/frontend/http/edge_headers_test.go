// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package httpingress

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relaycore/core/session"
	"github.com/spf13/viper"
)

const relayNames = agentservices.RequestHeader + ", X-Forwarded-For, X-Real-Ip, X-Forwarded-Host"

// hopRequests are a visitor's hop-by-hop headers in every spelling: each
// names the headers the relay sets for the agent.
var hopRequests = map[string]http.Header{
	"none":             {},
	"one line":         {"Connection": {relayNames}},
	"several lines":    {"Connection": {"close", agentservices.RequestHeader, "X-Forwarded-For", "X-Real-Ip", "X-Forwarded-Host"}},
	"case and spaces":  {"Connection": {" ,\t" + strings.ToUpper(relayNames) + " , ,", "x-nfltr-service\t"}},
	"with an upgrade":  {"Connection": {"upgrade, " + relayNames}, "Upgrade": {"websocket"}},
	"proxy-connection": {"Proxy-Connection": {relayNames}, "Keep-Alive": {"timeout=5"}, "Te": {"gzip"}, "Trailer": {relayNames}},
}

// edge is the relay's edge as its compositions mount it, in front of what
// Shares and front set for a share of the service docs, then next.
func edge(t *testing.T, next http.Handler) http.Handler {
	ing := newTestIngress(t, &session.Core{}, viper.New())
	return WithoutHopByHop(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set(agentservices.RequestHeader, "docs")
		r.Header.Set(session.AgentIDKey, harnessAgentID)
		ing.front(next).ServeHTTP(w, r)
	}))
}

// TestAVisitorsConnectionDropsNoHeaderOfTheRelays: a proxy drops the
// headers a request's Connection names (RFC 9110 7.6.1). The relay does so
// before it sets its own, so on every carrier the agent gets the service the
// share is for and the visitor's address, and of the visitor's hop-by-hop
// headers a protocol upgrade alone.
func TestAVisitorsConnectionDropsNoHeaderOfTheRelays(t *testing.T) {
	t.Parallel()
	seen := make(chan http.Header, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen <- r.Header.Clone() }))
	t.Cleanup(backend.Close)
	u, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	carriers := map[string]http.Handler{
		// The headers the ConnectHTTP message carries.
		"grpc": http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			req, _, err := prepareRequest(r, harnessAgentID, "t", time.Now().Add(time.Minute), time.Now())
			if err != nil {
				t.Error(err)
			}
			h := http.Header{}
			for k, vs := range req.GetRequest().GetHeaders() {
				h[k] = vs.GetHeaderValues()
			}
			seen <- h
		}),
		"peer": newProxyCache(nil).Get(u),
	}
	for carrier, next := range carriers {
		for name, hop := range hopRequests {
			r := visitorRequest(true)
			for k, vs := range hop {
				r.Header[k] = vs
			}
			edge(t, next).ServeHTTP(httptest.NewRecorder(), r)
			got := <-seen
			checkForwarded(t, got, wantForwarded("https"))
			if s := got.Values(agentservices.RequestHeader); len(s) != 1 || s[0] != "docs" {
				t.Errorf("%s, %s: the agent is told service %q, want docs", carrier, name, s)
			}
			connection, upgrade := "", ""
			if hop["Upgrade"] != nil {
				connection, upgrade = "Upgrade", "websocket"
			}
			if got.Get("Connection") != connection || got.Get("Upgrade") != upgrade {
				t.Errorf("%s, %s: Connection %q, Upgrade %q, want %q and %q", carrier, name, got["Connection"], got["Upgrade"], connection, upgrade)
			}
			for _, k := range []string{"Proxy-Connection", "Keep-Alive", "Te", "Trailer"} {
				if v := got.Values(k); len(v) > 0 {
					t.Errorf("%s, %s: %s: %q goes on", carrier, name, k, v)
				}
			}
		}
	}
}

// TestAShareOfOneServiceReachesNoOther: a visitor of the share of docs gets
// docs's own answer on the agent's HTTP sessions, whatever its headers name
// and whichever service's name its path starts with.
func TestAShareOfOneServiceReachesNoOther(t *testing.T) {
	t.Parallel()
	backend := func(name string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, name+" "+r.URL.Path) }))
		t.Cleanup(s.Close)
		return s.URL
	}
	handler, err := agent.NewTunnelHandler(agent.Config{AgentID: harnessAgentID, Logger: slog.New(slog.DiscardHandler),
		Routes: []agent.Route{{Prefix: "docs", Backend: backend("docs")}, {Prefix: "admin", Backend: backend("admin")}}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := viper.New()
	cfg.Set("default.request.timeout", 30*time.Second)
	h := startHarness(t, 0, relayCurrent, agentCurrent, func(ctx context.Context, client pb.DispatcherClient, dial agent.RelayDialer, logger *slog.Logger) {
		_ = agent.RunTunnel(ctx, client, dial, ctx, agent.Tunnel{HTTP: handler}, logger)
	}, func(context.Context, *session.TCPDispatcher, net.Conn) {})
	visit := edge(t, newAgentHTTP(h.d, slog.New(slog.DiscardHandler), testRelayCookie, cfg))
	for name, hop := range hopRequests {
		r := httptest.NewRequest(http.MethodGet, "http://"+fwdPublicHost+"/admin/keys", nil)
		for k, vs := range hop {
			r.Header[k] = vs
		}
		rec := httptest.NewRecorder()
		visit.ServeHTTP(rec, r)
		if got := rec.Body.String(); rec.Code != http.StatusOK || got != "docs /admin/keys" {
			t.Errorf("%s: %d %q, want docs's own answer", name, rec.Code, got)
		}
	}
}

// TestTheEdgeDropsAVisitorsCopiesOfTheRelaysHeaders: a CGI, FastCGI or WSGI
// service reads X_Forwarded_For and X-Forwarded-For as one variable
// (HTTP_X_FORWARDED_FOR), so a visitor's copy in either spelling goes; a
// header of the visitor's own stays.
func TestTheEdgeDropsAVisitorsCopiesOfTheRelaysHeaders(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, k := range []string{agentservices.RequestHeader, "X_Forwarded_For", "x_forwarded-host", "X-Forwarded_Proto", "X_Real_IP", "X-Real_Ip",
		"X_Nfltr_Service", "Nfltr_Person", "X_Browse_Prefix", "X_Tunnel_Agent_Id", "X_Authenticated_Agent", "X_Auth_Method", "X_Fleet_Token_ID"} {
		r.Header[http.CanonicalHeaderKey(k)] = []string{"forged"}
	}
	r.Header.Set("X_Request_Id", "mine")
	r.Header.Set("X-Request-Id", "mine")
	WithoutHopByHop(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if len(r.Header) != 2 {
			t.Errorf("past the edge: %v, want the visitor's two X-Request-Id alone", r.Header)
		}
	})).ServeHTTP(httptest.NewRecorder(), r)
}

// TestAServicesConnectionNamesNoHeaderOfTheRelays: a service's Connection
// goes no further than its own connection, so no proxy before the visitor
// drops a header the relay adds for it; an upgrade's says Upgrade alone.
func TestAServicesConnectionNamesNoHeaderOfTheRelays(t *testing.T) {
	t.Parallel()
	t.Run("grpc", func(t *testing.T) {
		t.Parallel()
		values := func(v ...string) *pb.HeaderValueList { return &pb.HeaderValueList{HeaderValues: v} }
		got := http.Header{"X-Robots-Tag": {"noindex"}}
		addAgentHeaders(map[string]*pb.HeaderValueList{"Connection": values("X-Robots-Tag, X-Hop"), "X-Hop": values("1"), "Keep-Alive": values("timeout=5"), "X-App": values("a", "b")}, got)
		if len(got) != 2 || got.Get("X-Robots-Tag") != "noindex" || len(got["X-App"]) != 2 {
			t.Errorf("the visitor gets %v", got)
		}
	})
	t.Run("upgrade on an HTTP session", func(t *testing.T) {
		t.Parallel()
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			c, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close() //nolint:errcheck
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade, X-Robots-Tag\r\nUpgrade: websocket\r\n\r\n")
			_ = brw.Flush()
		}))
		t.Cleanup(backend.Close)
		_, relay := startAgentHTTPLink(t, backend.URL)
		c, err := net.Dial("tcp", strings.TrimPrefix(relay, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close() //nolint:errcheck
		_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+fwdPublicHost+"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := resp.Header["Connection"]; resp.StatusCode != http.StatusSwitchingProtocols || len(got) != 1 || got[0] != "Upgrade" {
			t.Errorf("%d, Connection %q, want 101 and Upgrade alone", resp.StatusCode, got)
		}
	})
}

// TestAForwardingHeaderNamedInConnectionStays: it tells the relay that a
// proxy on its own host sent the request (security.trust_loopback), so a
// visitor of that proxy cannot take the sign away.
func TestAForwardingHeaderNamedInConnectionStays(t *testing.T) {
	t.Parallel()
	h := http.Header{"Connection": {"X-Forwarded-For, forwarded, X-Real-IP"}, "X-Forwarded-For": {"1"}, "Forwarded": {"2"}, "X-Real-Ip": {"3"}}
	stripHopByHopHeaders(h)
	if len(h) != 3 {
		t.Errorf("left %v, want the three forwarding headers", h)
	}
}
