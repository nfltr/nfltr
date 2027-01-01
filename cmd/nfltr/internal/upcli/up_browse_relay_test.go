// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orchlocal"
	"github.com/nfltr/nfltr/relay/client/presenceclient"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// TestUpAdvertisesBrowseOnlyWithARoot: the dashboard draws an agent that
// declares browse as a link to /browse/<agent>/. An agent: of named
// services has no root there (each service is /browse/<agent>/<service>/),
// so it declares no browse, tcp-only or not; a single http service, whose
// root is its target, does. The links `up` prints are on the relay's HTTP
// address (--http-addr), where /browse/ answers.
func TestUpAdvertisesBrowseOnlyWithARoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the local relay subprocess cleanup needs Unix")
	}
	relay, _ := startTestRelay(t)
	base := orchlocal.ProxyURL(relay.Config)
	common := Common{Server: orchlocal.ServerAddr(relay.Config), HTTPAddr: base}
	owner := &http.Client{Transport: &http.Transport{
		TLSClientConfig: machinecli.ForRelay(orchlocal.ServerAddr(relay.Config)).TLSConfig(relaytrust.WithPin(nil, relay.Pin)),
	}}
	defer owner.CloseIdleConnections()
	get := func(ctx context.Context, path string) ([]byte, int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			return nil, 0, err
		}
		resp, err := owner.Do(req)
		if err != nil {
			return nil, 0, err
		}
		defer resp.Body.Close() //nolint:errcheck
		b, err := io.ReadAll(resp.Body)
		return b, resp.StatusCode, err
	}
	capabilities := func(t *testing.T, id string) []string {
		list, err := presenceclient.List(context.Background(), get, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range list.GetAgents() {
			if a.GetAgentId() == id {
				return a.GetCapabilities()
			}
		}
		t.Fatalf("agent %s not listed: %v", id, list.GetAgents())
		return nil
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer backend.Close()

	for _, tc := range []struct {
		name, config string
		rows         int
		browse       bool
	}{
		{"tcp only agent", fmt.Sprintf("agent: cams\nservices:\n  db: { tcp: %d, e2ee: false }\n", echoServer(t)), 1, false},
		{"http services agent", fmt.Sprintf("agent: home\nmode: inspectable\nservices:\n  web: { http: %q, no_share: true }\n  db: { tcp: %d, e2ee: false }\n", backend.URL, echoServer(t)), 2, false},
		{"one http service", fmt.Sprintf("services:\n  site: { http: %q, no_share: true }\n", backend.URL), 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := Load(writeConfig(t, 0o600, tc.config), common)
			if err != nil {
				t.Fatal(err)
			}
			rows, stop := startRun(t, tc.rows, func(ctx context.Context, out io.Writer) error { return Run(ctx, f, out, RunOptions{}) })
			defer stop()
			var id string
			for _, r := range rows {
				id, _, _ = strings.Cut(r.AgentID, "/")
				if r.Type == "http" && !strings.HasPrefix(r.Access, base+"/browse/"+id+"/") {
					t.Errorf("%s's link %s, want one under %s/browse/%s/", r.Service, r.Access, base, id)
				}
			}
			if got := slices.Contains(capabilities(t, id), "browse"); got != tc.browse {
				t.Errorf("agent %s declares browse: %v, want %v", id, got, tc.browse)
			}
		})
	}
}
