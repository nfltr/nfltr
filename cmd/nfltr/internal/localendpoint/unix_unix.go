// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package localendpoint

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// listenUnix binds path's socket in a private directory beside it, makes it
// 0600, then renames it into place: no other user can connect to it in
// between (a chmod after bind leaves that window).
func listenUnix(path string) (net.Listener, error) {
	dir := filepath.Dir(path)
	if n := max(len(path), len(dir)+unixBindOverhead); n > maxUnixPath {
		return nil, fmt.Errorf("%w: %s takes %d bytes to bind (its directory + %d), the limit is %d: use a shorter path", ErrUnixPathTooLong, path, n, unixBindOverhead, maxUnixPath)
	}
	if err := checkPrivateDir(dir); err != nil {
		return nil, err
	}
	if err := removeStale(path); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(dir, unixBindPrefix)
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp) //nolint:errcheck
	ln, err := net.Listen("unix", filepath.Join(tmp, "s"))
	if err != nil {
		return nil, err
	}
	ul := ln.(*net.UnixListener)
	ul.SetUnlinkOnClose(false) // its bound name moves
	if err := os.Chmod(filepath.Join(tmp, "s"), 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	if err := os.Rename(filepath.Join(tmp, "s"), path); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return &unixListener{UnixListener: ul, path: path}, nil
}

// maxUnixPath is the longest socket path bind takes: sun_path's size less
// its terminating NUL (103 bytes on macOS and the BSDs, 107 on Linux).
const maxUnixPath = len(syscall.RawSockaddrUnix{}.Path) - 1

// unixBindPrefix names listenUnix's temporary subdirectory; its socket,
// <dir>/<prefix><up to 10 digits (os.MkdirTemp)>/s, is unixBindOverhead
// bytes longer than dir.
const (
	unixBindPrefix   = ".nfltr-"
	unixBindOverhead = len("/"+unixBindPrefix) + 10 + len("/s")
)

// ErrUnixPathTooLong: a unix: socket path the system cannot bind; the
// error wrapping it names the bytes binding takes (the path, or its
// directory plus unixBindOverhead) and maxUnixPath.
var ErrUnixPathTooLong = errors.New("unix socket path too long")

// unixListener removes its socket file when closed.
type unixListener struct {
	*net.UnixListener
	path string
}

func (l *unixListener) Close() error {
	err := l.UnixListener.Close()
	_ = os.Remove(l.path)
	return err
}

func (l *unixListener) Addr() net.Addr { return &net.UnixAddr{Name: l.path, Net: "unix"} }

// checkPrivateDir refuses a directory another user owns or may write to:
// they could replace the socket under the application.
func checkPrivateDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("unix socket directory %s belongs to another user (uid %d)", dir, st.Uid)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("unix socket directory %s is writable by group or others (mode %04o): use a directory only you can write to, e.g. $XDG_RUNTIME_DIR", dir, info.Mode().Perm())
	}
	return nil
}

// removeStale removes a socket at path nothing answers on; a live one, or
// anything that is not a socket, is an error.
func removeStale(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode().Type() != os.ModeSocket {
		return fmt.Errorf("%s exists and is not a socket", path)
	}
	if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
		_ = c.Close()
		return fmt.Errorf("%s is in use by another process", path)
	}
	return os.Remove(path)
}
