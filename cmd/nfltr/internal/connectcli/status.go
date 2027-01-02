// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/localendpoint"
	"github.com/nfltr/nfltr/internal/platform/metrics"
)

// ServeStatus serves GET /status (doc's JSON) and GET /metrics
// (Prometheus text) on the local endpoint spec until ctx ends. spec must
// stay on this machine: a unix socket, a pipe or loopback TCP.
func ServeStatus(ctx context.Context, spec string, doc func() any) error {
	if !localendpoint.Loopback(spec) {
		return fmt.Errorf("status %s: want a loopback address (127.0.0.1:<port>), unix:<path> or pipe:<name>", spec)
	}
	ln, err := localendpoint.Listen(spec)
	if err != nil {
		return fmt.Errorf("status %s: %w", spec, err)
	}
	srv := &http.Server{Handler: statusHandler(doc), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	context.AfterFunc(ctx, func() { _ = srv.Close() })
	return nil
}

// statusHandler is ServeStatus's pages, for this machine's programs only.
func statusHandler(doc func() any) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc())
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		doc() // counts the hints' evidence that only time shows (a stall still running)
		serveMetrics(w, r)
	})
	return localendpoint.OwnHost(mux)
}

// serveMetrics writes the process's metrics as Prometheus text.
func serveMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", metrics.TextContentType)
	_ = metrics.WriteText(w)
}
