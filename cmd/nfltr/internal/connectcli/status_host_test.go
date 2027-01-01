// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A web page whose name was pointed at this machine (DNS rebinding) asks
// under its own name and this port: it reads neither the status nor the
// metrics, and is told the address that does.
func TestStatusRefusesAnotherSitesName(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(statusHandler(func() any { return "the status" }))
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	for host, want := range map[string]int{
		addr:                      http.StatusOK,
		"localhost:" + port:       http.StatusOK,
		"rebound.example:" + port: http.StatusForbidden,
	} {
		for _, path := range []string{"/status", "/metrics"} {
			req, _ := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
			req.Host = host
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != want || want == http.StatusForbidden && !strings.Contains(string(b), "127.0.0.1:"+port) {
				t.Errorf("%s of Host %s: %d %q, want %d", path, host, resp.StatusCode, b, want)
			}
		}
	}
}
