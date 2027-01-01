// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"os/exec"
	"strings"
	"testing"
)

// foreign are the other projects' packages a program that imports this one
// links, by prefix, each with what needs it. A new line is weight for every
// app: say why nothing here does its work.
var foreign = map[string]string{
	"google.golang.org/grpc":                       "Offer registers its address on the relay's gRPC stream, the only place a relay takes one",
	"google.golang.org/protobuf":                   "the relay's messages: that stream's, and each session's opening",
	"google.golang.org/genproto/googleapis/rpc/":   "a gRPC refusal's reason",
	"golang.org/x/":                                "HTTP/2, QUIC's ciphers and sockets, rate limits",
	"github.com/cloudflare/circl/":                 "blind RSA: the passes a share's box may ask for",
	"github.com/gtank/ristretto255":                "the group of the code's pairing (CPace)",
	"filippo.io/edwards25519":                      "ristretto255's curve",
	"github.com/coder/websocket":                   "the box's way through a proxy that passes nothing else",
	"github.com/hashicorp/golang-lru/v2/simplelru": "the box's sources, bounded",
	"github.com/hashicorp/golang-lru/v2/internal":  "simplelru's list",
	"github.com/jackpal/gateway":                   "the router's address on each system, to ask it for a port",
}

// A program that imports this package links no other project's package but
// those of foreign, and each line of foreign is one it links.
func TestImports(t *testing.T) {
	t.Parallel()
	out, err := exec.Command("go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	linked := map[string]bool{}
	for p := range strings.FieldsSeq(string(out)) {
		ok := strings.HasPrefix(p, "github.com/nfltr/")
		for prefix := range foreign {
			if strings.HasPrefix(p, prefix) {
				ok, linked[prefix] = true, true
			}
		}
		if !ok {
			t.Errorf("links %s: see foreign", p)
		}
	}
	for prefix := range foreign {
		if !linked[prefix] {
			t.Errorf("links nothing of %s any more: take its line out of foreign", prefix)
		}
	}
}
