// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// notRelayClients are the files whose HTTP clients follow redirects on
// purpose, and what they talk to.
var notRelayClients = map[string]string{
	"cmd/nfltr/internal/updatecli/update.go":              "the release files' host; what it installs is signed",
	"cmd/nfltr/internal/orchlocal/orchlocal.go":           "this machine's own relay, asked whether it is ready",
	"relay/org/orgenrol/issuer.go":                        "the audit sink the organisation named",
	"relay/org/orgpki/signin.go":                          "the IdP a rule the root signed names",
	"relaycore/core/pluspass/verify.go":                   "a relay's pass issuer, which its operator named",
	"relaycore/core/anonshare/quic.go":                    "reads the client's TLS settings, sends nothing on it",
	"cmd/nfltr/internal/anoncli/sharelab/sharelab.go":     "a lab's relays, for tests",
	"cmd/nfltr/internal/anoncli/offlinelab/offlinelab.go": "a lab's relay that refuses, for tests",
	"cmd/nfltr/internal/anoncli/carrier_js.go":            "a page's fetch: anonshare.Client.call tells it to refuse redirects",
	"relay/client/mailboxclient/health.go":                "mailboxclient.Client.call wraps it",
	"relay/client/machinecred/resolve.go":                 "Machines wraps it",
	"cmd/nfltr/internal/transportcli/peers.go":            "fetchConnectedPeersFromBaseURL wraps it",
	"cmd/nfltr/internal/orchlocal/machine.go":             "machinecert.Client wraps it",
	"relaycore/core/anonshare/client.go":                  "carrierHTTP wraps it",
	"relay/client/machinecert/machinecert.go":             "httpClient wraps it",
	"relay/client/relaytrust/client.go":                   "relaytrust.Client itself",
}

// A relay's answer never sends a client's request to a host it names: each
// http.Client of the client code is relaytrust.Client's, or says its own
// CheckRedirect, or is one of notRelayClients.
func TestRelayClientsFollowNoRedirect(t *testing.T) {
	t.Parallel()
	const root = "../.."
	unused := map[string]bool{}
	for f := range notRelayClients {
		unused[f] = true
	}
	for _, dir := range []string{"cmd/nfltr", "relay/client", "relay/org", "relaycore/core"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			for _, pos := range followingClients(f) {
				if _, ok := notRelayClients[rel]; ok {
					delete(unused, rel)
					continue
				}
				t.Errorf("%s:%d: an http.Client that follows redirects: wrap it in relaytrust.Client (a relay must not send a request to a host it names)", rel, fset.Position(pos).Line)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for f := range unused {
		t.Errorf("notRelayClients names %s, which has no such client: remove it", f)
	}
}

// followingClients are where f makes an http.Client with no CheckRedirect
// outside a relaytrust.Client call, or uses http's default one.
func followingClients(f *ast.File) (at []token.Pos) {
	isSel := func(e ast.Expr, pkg string, names ...string) bool {
		s, ok := e.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		x, ok := s.X.(*ast.Ident)
		if !ok || x.Name != pkg {
			return false
		}
		for _, n := range names {
			if s.Sel.Name == n {
				return true
			}
		}
		return false
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if isSel(n.Fun, "relaytrust", "Client") {
				return false
			}
		case *ast.CompositeLit:
			if !isSel(n.Type, "http", "Client") {
				return true
			}
			for _, e := range n.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "CheckRedirect" {
						return true
					}
				}
			}
			at = append(at, n.Pos())
		case *ast.SelectorExpr:
			if isSel(n, "http", "DefaultClient", "Get", "Post", "PostForm", "Head") {
				at = append(at, n.Pos())
			}
		}
		return true
	})
	return at
}
