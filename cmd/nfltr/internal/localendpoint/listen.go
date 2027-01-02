// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package localendpoint opens the local endpoints an application reaches
// nfltr sessions through: loopback TCP, an AF_UNIX socket only its user can
// connect to, or a Windows named pipe whose DACL grants only the current
// user.
package localendpoint

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

// Kinds of endpoint, as Parse names them.
const (
	TCP  = "tcp"
	Unix = "unix"
	Pipe = "pipe"
	// UDP is udp:host:port, a datagram listener (ListenPacket), never
	// Listen's.
	UDP = "udp"
)

// Parse splits spec into its kind and address: unix:<path>, pipe:<name>
// (\\.\pipe\<name>), udp:host:port or host:port (a host-less :PORT is 127.0.0.1). It
// binds nothing.
func Parse(spec string) (kind, addr string, err error) {
	switch {
	case strings.HasPrefix(spec, "unix:"):
		addr = strings.TrimPrefix(spec, "unix:")
		if addr == "" {
			return "", "", errors.New("unix: needs a socket path")
		}
		return Unix, addr, nil
	case strings.HasPrefix(spec, "pipe:"):
		name := strings.TrimPrefix(spec, "pipe:")
		if name == "" || strings.ContainsAny(name, `\/`) {
			return "", "", fmt.Errorf("pipe:%s: want a pipe name without slashes (it becomes \\\\.\\pipe\\<name>)", name)
		}
		return Pipe, `\\.\pipe\` + name, nil
	case strings.HasPrefix(spec, "udp:"):
		hp := strings.TrimPrefix(spec, "udp:")
		if _, _, err := net.SplitHostPort(hp); err != nil {
			return "", "", fmt.Errorf("listen %q: want udp:host:port or udp::port", spec)
		}
		return UDP, cliutil.LocalListenAddr(hp), nil
	}
	if _, _, err := net.SplitHostPort(spec); err != nil {
		return "", "", fmt.Errorf("listen %q: want host:port, :port, unix:<path> or pipe:<name>", spec)
	}
	return TCP, cliutil.LocalListenAddr(spec), nil
}

// Listen opens the endpoint spec names (Parse). A unix socket's directory
// must belong to this user and be writable by it alone; the socket is mode
// 0600, and a stale one (nothing answers) is replaced. A pipe exists only
// on Windows and refuses to start when the name is taken.
func Listen(spec string) (net.Listener, error) {
	kind, addr, err := Parse(spec)
	if err != nil {
		return nil, err
	}
	switch kind {
	case Unix:
		return listenUnix(addr)
	case Pipe:
		return listenPipe(addr)
	case UDP:
		return nil, fmt.Errorf("listen %q: a datagram endpoint (ListenPacket)", spec)
	}
	ln, err := net.Listen("tcp", addr)
	if errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, wsaEADDRINUSE) {
		return nil, fmt.Errorf("%w: another program on this machine uses this port: stop it, or give another port", err)
	}
	return ln, err
}

// wsaEADDRINUSE is Windows' number for it: syscall.EADDRINUSE there is one
// of Go's own, which no system call returns.
const wsaEADDRINUSE = syscall.Errno(10048)

// Loopback reports whether spec stays on this machine: a unix socket, a
// pipe or TCP or UDP on a loopback address.
func Loopback(spec string) bool {
	kind, addr, err := Parse(spec)
	if err != nil {
		return false
	}
	if kind != TCP && kind != UDP {
		return true
	}
	host, _, _ := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}
