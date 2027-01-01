// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package localendpoint

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/sockdir"
)

func TestParse(t *testing.T) {
	for _, c := range []struct{ spec, kind, addr string }{
		{":5432", TCP, "127.0.0.1:5432"},
		{"0.0.0.0:80", TCP, "0.0.0.0:80"},
		{"unix:/run/x.sock", Unix, "/run/x.sock"},
		{"pipe:nfltr-ledger", Pipe, `\\.\pipe\nfltr-ledger`},
		{"udp::5353", UDP, "127.0.0.1:5353"},
		{"udp:0.0.0.0:53", UDP, "0.0.0.0:53"},
	} {
		kind, addr, err := Parse(c.spec)
		if err != nil || kind != c.kind || addr != c.addr {
			t.Errorf("Parse(%q) = %s %s %v, want %s %s", c.spec, kind, addr, err, c.kind, c.addr)
		}
	}
	for _, bad := range []string{"", "5432", "unix:", "pipe:", `pipe:a\b`, "udp:", "udp:53"} {
		if _, _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q): want an error", bad)
		}
	}
	for spec, want := range map[string]bool{":1": true, "127.0.0.1:1": true, "localhost:1": true, "[::1]:1": true, "0.0.0.0:1": false, "unix:/x": true, "udp::53": true, "udp:0.0.0.0:53": false} {
		if Loopback(spec) != want {
			t.Errorf("Loopback(%q) != %v", spec, want)
		}
	}
}

func TestUnixSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are Unix")
	}
	dir := sockdir.Make(t)
	path := filepath.Join(dir, "s.sock")
	ln, err := Listen("unix:" + path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Type() != os.ModeSocket || info.Mode().Perm() != 0o600 {
		t.Fatalf("socket %v %v, want a 0600 socket", info.Mode(), err)
	}
	if _, err := Listen("unix:" + path); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("second listener on a live socket: %v, want in use", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	c, err := Dial("unix:" + path)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("hi"))
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "hi" {
		t.Fatalf("echo %q %v", b, err)
	}
	_ = c.Close()
	_ = ln.Close()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("socket left after Close: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("left in the directory: %v", entries)
	}

	// A stale socket (its process gone) is replaced.
	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = stale.Close()
	again, err := Listen("unix:" + path) // not ln: the accept loop above may still read it
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	_ = again.Close()

	// A directory others can write to is refused.
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen("unix:" + path); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Fatalf("world-writable dir: %v, want refused", err)
	}
	_ = os.Chmod(dir, 0o700)
}

// TestListenTakenPortSaysWhatToDo: the refusal of a port another program
// holds names the port and the way on, not only the system's words.
func TestListenTakenPortSaysWhatToDo(t *testing.T) {
	t.Parallel()
	held, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	ln, err := Listen(held.Addr().String())
	if err == nil {
		_ = ln.Close()
		t.Fatalf("a second listener on %s", held.Addr())
	}
	for _, want := range []string{held.Addr().String(), "another program on this machine uses this port", "give another port"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
}
