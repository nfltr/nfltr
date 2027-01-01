// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRelayDialsSendClientGeneration: every gRPC connection this module
// makes sends the client generation a v2 relay may require: it goes
// through grpcclient (NewClientConn, NewMTLSClientConn: their options
// carry grpcclient.ClientIdentity), or a file that dials gRPC itself adds
// grpcclient.ClientIdentity(). tcp-connect's HTTP requests are checked by
// its stand-in relay (transportcli newTunnelRelay).
func TestRelayDialsSendClientGeneration(t *testing.T) {
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if r, _ := filepath.Rel(root, path); r == "relay" || r == "relaycore" || r == "send" || r == "pipe" || r == "closed" {
				return filepath.SkipDir // its own copy of this check (stack)
			}
		}
		if d.IsDir() {
			switch d.Name() {
			case "vendor", "out", "node_modules", "testdata", ".git", ".claude":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		src := string(b)
		for _, dial := range []string{"grpc.NewClient(", "grpc.Dial(", "grpc.DialContext("} {
			if strings.Contains(src, dial) && !strings.Contains(src, "grpcclient.ClientIdentity()") {
				t.Errorf("%s calls %s without grpcclient.ClientIdentity(): its calls carry no client generation", path, dial)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
