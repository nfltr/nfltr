// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"net/http"
	"strings"
	"testing"
)

// A directory's file server answers the agent, which passes on the public
// host the visitor asked for, and this machine's own names; not a web page
// whose name was pointed at this machine (DNS rebinding): its Host carries
// the file server's port.
func TestDirTargetRefusesAnotherSitesName(t *testing.T) {
	t.Parallel()
	cfg := &Config{Routes: dirScheme + writeSite(t)}
	restore, err := serveDirTargets(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	addr := strings.TrimPrefix(cfg.Routes, "http://")
	_, port, _ := strings.Cut(addr, ":")
	for host, want := range map[string]int{
		addr:                      http.StatusOK,
		"localhost:" + port:       http.StatusOK,
		"site.relay.example":      http.StatusOK,
		"site.relay.example:8444": http.StatusOK,
		"rebound.example:" + port: http.StatusForbidden,
	} {
		req, _ := http.NewRequest(http.MethodGet, cfg.Routes+"/", nil)
		req.Host = host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("Host %s: %d, want %d", host, resp.StatusCode, want)
		}
	}
}
