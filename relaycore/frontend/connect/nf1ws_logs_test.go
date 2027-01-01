// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"bytes"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relaycore/core/session"
	"github.com/nfltr/nfltr/relaycore/core/sharecode"
)

// TestAWebSocketsPageIsNotLogged: the page that opens an nf1 WebSocket may
// be a share's, whose host has the share's code.
func TestAWebSocketsPageIsNotLogged(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f := &Frontend{Logger: logger, Core: &session.Core{TCPDispatcher: session.NewTCPDispatcher(slog.New(slog.DiscardHandler), nil, nil)}}
	f.nf1Limits().ws.enabled = true
	served := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(served)
		f.serveNF1WebSocket(w, r, Config{Enabled: true, NF1: true})
	}))
	defer srv.Close()
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, srv.URL, nil)
	code := sharecode.New()
	for k, v := range map[string]string{"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version": "13",
		"Sec-WebSocket-Protocol": NF1Subprotocol, "Origin": "https://" + code + ".shares.example"} {
		r.Header.Set(k, v)
	}
	if err := r.Write(c); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("HTTP/1.1 101"))
	if _, err := c.Read(got); err != nil || string(got) != "HTTP/1.1 101" {
		t.Fatalf("the upgrade answered %q, %v", got, err)
	}
	_ = c.Close()
	<-served
	if !strings.Contains(logs.String(), "nf1: websocket") || strings.Contains(logs.String(), code) {
		t.Fatalf("want the connection's line, without the share's code:\n%s", logs.String())
	}
}
