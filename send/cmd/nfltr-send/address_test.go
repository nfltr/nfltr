// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
)

// An address file group or others may read is refused, except on Windows,
// where the mode does not reflect the file's ACL (every writable file is
// 0666) and the file is as private as its directory (review 2026-11-17,
// F4).
func TestReadAddressMode(t *testing.T) {
	t.Parallel()
	f := filepath.Join(t.TempDir(), "addr")
	if err := os.WriteFile(f, []byte("nf1example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := readAddress(f)
	if runtime.GOOS == "windows" {
		if err != nil || got != "nf1example" {
			t.Fatalf("windows: %q, %v; want the address read", got, err)
		}
		return
	}
	if err == nil {
		t.Fatal("an address file others may read was read")
	}
	if err := os.Chmod(f, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readAddress(f); err != nil || got != "nf1example" {
		t.Fatalf("mode 0600: %q, %v", got, err)
	}
}

// A link to what a machine's inbox received is read as its address, a secret
// too: never from the command line. One of the other kind, a newer one and one
// that was cut say so, and no error repeats the text.
func TestLinkIsAnAddress(t *testing.T) {
	t.Parallel()
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := capaddr.Format(l.Address())
	if err != nil {
		t.Fatal(err)
	}
	get, _ := capaddr.Link(capaddr.LinkGet, l.Address())
	put, _ := capaddr.Link(capaddr.LinkPut, l.Address())
	for _, s := range []string{get, plain, "a code"} {
		want := plain
		if s == "a code" {
			want = s
		}
		if got, err := plainAddress(s); err != nil || got != want {
			t.Errorf("%.30s: %v, or not its address", s, err)
		}
	}
	if !isAddress(get) || !isAddress(plain) || isAddress("https://ferry.nfltr.xyz/s#1234") {
		t.Error("isAddress")
	}
	for s, want := range map[string]string{put: "nfltr-send send", get[:len(get)-5]: "copy it again", strings.Replace(get, "#g1", "#g9", 1): "nfltr update"} {
		if got, err := plainAddress(s); err == nil || got != "" || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), plain[8:30]) {
			t.Errorf("%.30s: %q, want %q", s, err, want)
		}
	}
	if code := receiveCmd(t.Context(), []string{get}); code != 1 {
		t.Errorf("on the command line: exit %d", code)
	}
}
