// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nfltr/nfltr/relay/proto/wire/chunking"
)

// trailerBackend sends a trailer it announced and one it did not, after a
// body of its path's kind; /cut dies before the end.
func trailerBackend(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Sum")
		w.Header().Set("Content-Type", "text/html") // a body the agent may rewrite
		w.WriteHeader(http.StatusOK)
		if r.URL.Path != "/empty" {
			_, _ = io.WriteString(w, "body")
		}
		_ = http.NewResponseController(w).Flush()
		if r.URL.Path == "/cut" {
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("X-Sum", "abc")
		w.Header().Set(http.TrailerPrefix+"X-Late", "1")
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// TestTrailersGoWithTheLastChunk: on the gRPC stream a service's trailers
// are in the message that ends its response, in no other, and in none when
// the body was cut.
func TestTrailersGoWithTheLastChunk(t *testing.T) {
	t.Parallel()
	url := trailerBackend(t)
	for _, path := range []string{"/body", "/empty", "/cut"} {
		msg := newTestProxyRequest(http.MethodGet, path)
		fwd := resolvedForward{targetBase: url, strippedPath: path}
		resp, err := forwardRequest(t.Context(), http.DefaultClient, msg, fwd, "a1", nil)
		if err != nil {
			t.Fatal(err)
		}
		stream := &stubSendStream{}
		_, err = sendResponse(context.Background(), stream.Send, resp, msg, fwd, nil)
		_ = resp.Body.Close()
		if (err != nil) != (path == "/cut") {
			t.Fatalf("%s: %v", path, err)
		}
		for i, m := range stream.sent {
			r := m.GetResponse()
			ends := path != "/cut" && i == len(stream.sent)-1
			if ends && chunking.IsChunked(r.Headers) && !chunking.IsLastChunk(r.Headers) {
				t.Fatalf("%s: message %d is not the last chunk", path, i)
			}
			sum, late := r.Trailers["X-Sum"].GetHeaderValues(), r.Trailers["X-Late"].GetHeaderValues()
			if ends && (len(sum) != 1 || sum[0] != "abc" || len(late) != 1 || late[0] != "1") || !ends && len(r.Trailers) > 0 {
				t.Errorf("%s: message %d of %d has the trailers %v", path, i, len(stream.sent), r.Trailers)
			}
		}
	}
}

// TestTunnelHandlerPassesTrailers: the same on a link session.
func TestTunnelHandlerPassesTrailers(t *testing.T) {
	t.Parallel()
	h, err := NewTunnelHandler(Config{AgentID: "a1", Routes: []Route{{Backend: trailerBackend(t)}}, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	for _, path := range []string{"/body", "/empty"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.Trailer.Get("X-Sum") != "abc" || resp.Trailer.Get("X-Late") != "1" {
			t.Errorf("%s: trailers %v, %v", path, resp.Trailer, err)
		}
	}
}
