// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestFirstNameserver(t *testing.T) {
	p := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(p, []byte("# termux\nsearch lan\nnameserver 8.8.8.8\nnameserver 1.1.1.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := firstNameserver(p); got != "8.8.8.8" {
		t.Errorf("firstNameserver = %q, want 8.8.8.8", got)
	}
	if got := firstNameserver(p + ".missing"); got != "" {
		t.Errorf("missing file: firstNameserver = %q, want empty", got)
	}
}

// The app rewrites the file when the phone's network changes (Wi-Fi <->
// mobile data): the next lookup dials the new first nameserver, without a
// restart that would cut the open sessions.
func TestNameserverDialFollowsTheFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "resolv.conf")
	write := func(s string) {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	dial := dialNameserver(p, func(_ context.Context, _, addr string) (net.Conn, error) {
		got = append(got, addr)
		return nil, errors.New("not dialled")
	})
	write("nameserver 192.168.1.1\n")
	_, _ = dial(context.Background(), "udp", "ignored:53")
	write("nameserver 10.20.30.40\nnameserver 2001:db8::1\n")
	_, _ = dial(context.Background(), "udp", "ignored:53")
	write("# no server\n")
	if _, err := dial(context.Background(), "udp", "ignored:53"); err == nil {
		t.Error("a file with no nameserver: want an error, not a dial")
	}
	want := []string{"192.168.1.1:53", "10.20.30.40:53"}
	if !slices.Equal(got, want) {
		t.Errorf("dialled %v, want %v", got, want)
	}
}
