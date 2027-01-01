// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The client rows of the per-binary link table; the relays'
// rows live with them in their own repositories. Each row lists what the binary must not
// link (path prefixes of `go list -deps`) and what it must. No binary here
// can link the relay server: its module is not in the build
// (TestNoPrivateModules).

const rootModule = "github.com/nfltr/nfltr/"

// modelPrefixes are the model and agent packages of the root module that
// stayed when orch left (the orch plugin, orch-freeze step 5): the
// relay is pure transport and links none of them.
var modelPrefixes = []string{
	rootModule + "internal/domain/",
	rootModule + "internal/platform/nodeagentenv",
}

// artifactSeal sealed artifacts for the relay blob store (age); orch
// dropped it with the blobs, so
// no binary links it.
var artifactSeal = []string{rootModule + "internal/application/artifactseal", "filippo.io/age"}

// hostedOnly are linked only by the hosted relay (cmd/server registers them
// through relayserver.Register): one import edge puts megabytes back into
// nfltr.
var hostedOnly = []string{
	"github.com/jackc/pgx/",
}

// deletedFeatures are the libraries of features the relay core cut deleted
// (OPA, async dispatch over Pulsar, JWT, the orchestration first-frame
// hold): no binary
// links them.
var deletedFeatures = []string{
	"github.com/open-policy-agent/opa/",
	"github.com/apache/pulsar-client-go/",
	"github.com/golang-jwt/",
	"github.com/minio/minio-go/", // the blob service's S3 store
}

// wireGuard is the removed `nfltr wg` and the relay's WireGuard frontend:
// the clients link none of it.
var wireGuard = []string{
	"golang.zx2c4.com/",
	"gvisor.dev/",
	"github.com/nfltr/nfltr/relay/client/wg",
	"github.com/nfltr/nfltr/relay/client/agent/wgexit",
	"github.com/nfltr/nfltr/relay/proto/wire/wgwire",
}

// promClient is the Prometheus client library: its initialisers (the Go
// and process collectors, procfs, expvar) ran in every nfltr process and
// cost an nfltr pipe 1 to 3 ms to its first byte on a CI runner; nfltr serves its
// metrics through internal/platform/metrics instead.
var promClient = []string{"github.com/prometheus/"}

// hostedWeb is the hosted site's assets: the client embeds its own page
// scripts (cmd/nfltr/internal/uiassets).
var hostedWeb = []string{rootModule + "web"}

func TestBinaryLinkTable(t *testing.T) {
	for _, row := range []struct {
		pkg     string
		mustNot []string
		must    []string
	}{
		// nfltr links the relay client's p2p.BrowserDirect (pion): its share
		// answers a browser page's WebRTC path (sharedirect.go, the one
		// place). Stripped linux/amd64: 27,234,464 -> 31,637,664 bytes
		// (+4,403,200; NFLTR_SIZE_BUDGET_BYTES holds it).
		{pkg: rootModule + "cmd/nfltr", mustNot: slices.Concat(hostedOnly, deletedFeatures, clientForbidden(), artifactSeal, wireGuard, hostedWeb, promClient)},
		{pkg: rootModule + "cmd/nfltr-browser", mustNot: slices.Concat(hostedOnly, deletedFeatures, clientForbidden(), artifactSeal, wireGuard, promClient), must: []string{"github.com/pion/webrtc/"}},
	} {
		t.Run(filepath.Base(row.pkg), func(t *testing.T) {
			deps := goListDeps(t, row.pkg)
			for _, d := range deps {
				if i := slices.IndexFunc(row.mustNot, func(p string) bool {
					if one, ok := strings.CutSuffix(p, "$"); ok {
						return d == one
					}
					return strings.HasPrefix(d, p)
				}); i >= 0 {
					t.Errorf("%s links %s (forbidden: %s)", row.pkg, d, row.mustNot[i])
				}
			}
			for _, m := range row.must {
				if !slices.ContainsFunc(deps, func(d string) bool { return strings.HasPrefix(d, m) }) {
					t.Errorf("%s does not link %s", row.pkg, m)
				}
			}
		})
	}
}

// goListDeps is pkg's dependencies. go test caches a result by the files
// the test itself opens, not those its go list child reads, so it stats
// every Go file of every dependency (and go.mod, vendor/modules.txt): an
// import added anywhere then reruns the test instead of replaying a pass.
func goListDeps(t *testing.T, pkg string) []string {
	t.Helper()
	root := filepath.Join("..", "..")
	cmd := exec.Command("go", "list", "-mod=vendor", "-deps", "-f", `{{.ImportPath}} {{.Dir}} {{join .GoFiles " "}}`, pkg)
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps %s: %v\n%s", pkg, err, out)
	}
	for _, f := range []string{"go.mod", filepath.Join("vendor", "modules.txt")} {
		_, _ = os.Stat(filepath.Join(root, f))
	}
	var deps []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		deps = append(deps, f[0])
		for _, name := range f[min(2, len(f)):] {
			_, _ = os.Stat(filepath.Join(f[1], name))
		}
	}
	return deps
}

// clientForbidden is modelPrefixes for nfltr: nodeagentenv names the
// environment both the client's A2A commands and a node's agents read (one
// list of names), so the client may link it. allow:wrapper
func clientForbidden() []string {
	return slices.DeleteFunc(slices.Clone(modelPrefixes), func(p string) bool {
		return p == rootModule+"internal/platform/nodeagentenv"
	})
}

// pionFree are the programs TestPionBehindOneAdapter reads.
var pionFree = []struct{ pkg, goos, goarch string }{{rootModule + "cmd/nfltr", "", ""}}

// TestPionBehindOneAdapter: in the programs of pionFree, no
// package of this module imports pion or p2p/rtc: the share's WebRTC path
// (internal/paths, its one adapter) is deleted, and nf1's WebRTC path
// (relay spec/BrowserPeer.tla) brings its own adapter back with a check.
func TestPionBehindOneAdapter(t *testing.T) {
	for _, c := range pionFree {
		cmd := exec.Command("go", "list", "-mod=vendor", "-deps", "-f", `{{.ImportPath}} {{join .Imports " "}}`, c.pkg)
		cmd.Dir = filepath.Join("..", "..")
		if c.goos != "" {
			cmd.Env = append(os.Environ(), "GOOS="+c.goos, "GOARCH="+c.goarch)
		}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list -deps %s: %v\n%s", c.pkg, err, out)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			f := strings.Fields(line)
			if !strings.HasPrefix(f[0], rootModule) || otherTree(f[0]) {
				continue
			}
			for _, imp := range f[1:] {
				if strings.HasPrefix(imp, "github.com/pion/") || imp == "github.com/nfltr/nfltr/relay/client/p2p/rtc" {
					t.Errorf("%s (%s): %s imports %s", c.pkg, c.goos, f[0], imp)
				}
			}
		}
	}
}
