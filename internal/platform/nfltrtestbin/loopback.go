// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfltrtestbin

import (
	"encoding/hex"
	"errors"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// RequireLoopbackListeners fails t when process pid listens (TCP) or
// receives (UDP) on any address but loopback: a relay a test starts must
// not be reachable from the network (a relay's replica link once bound
// every interface on a test machine).
func RequireLoopbackListeners(t testing.TB, pid int) {
	t.Helper()
	addrs, err := listenAddrs(pid)
	if errors.Is(err, fs.ErrPermission) {
		// a non-dumpable process (Linux): its sockets are not ours to
		// list; macOS's lsof lists them
		t.Logf("listeners of pid %d not checked: %v", pid, err)
		return
	}
	if err != nil {
		t.Fatalf("listeners of pid %d: %v", pid, err)
	}
	if len(addrs) == 0 {
		t.Fatalf("pid %d listens on nothing: the listing failed", pid)
	}
	for _, a := range addrs {
		if !loopbackAddr(a) {
			t.Fatalf("pid %d listens on %s, not loopback (all listeners: %v)", pid, a, addrs)
		}
	}
}

// listenAddrs is pid's listening TCP and unconnected UDP local
// addresses (host:port): on Linux from /proc (its socket inodes in the
// tables of its own network namespace; lsof and ss may see none of a
// test's children), else from lsof.
func listenAddrs(pid int) ([]string, error) {
	proc := "/proc/" + strconv.Itoa(pid)
	if _, err := os.Stat(proc); err == nil {
		return procListenAddrs(proc)
	}
	out, err := exec.Command("lsof", "-nP", "-a", "-p", strconv.Itoa(pid), "-i").Output() // #nosec G204 -- fixed argv, a pid number
	var addrs []string
	for line := range strings.Lines(string(out)) {
		f := strings.Fields(line)
		if len(f) < 9 || f[0] == "COMMAND" || strings.Contains(line, "->") {
			continue
		}
		if f[len(f)-2] == "UDP" {
			addrs = append(addrs, f[len(f)-1])
		} else if f[len(f)-1] == "(LISTEN)" {
			addrs = append(addrs, f[len(f)-2])
		}
	}
	if len(addrs) == 0 && err != nil {
		return nil, err
	}
	return addrs, nil
}

// procListenAddrs reads proc's sockets: TCP in state LISTEN (0A), UDP
// with no remote address.
func procListenAddrs(proc string) ([]string, error) {
	fds, err := os.ReadDir(proc + "/fd")
	if err != nil {
		return nil, err
	}
	inodes := map[string]bool{}
	for _, fd := range fds {
		if l, err := os.Readlink(proc + "/fd/" + fd.Name()); err == nil && strings.HasPrefix(l, "socket:[") {
			inodes[strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")] = true
		}
	}
	var addrs []string
	for _, table := range []string{"tcp", "tcp6", "udp", "udp6"} {
		b, err := os.ReadFile(proc + "/net/" + table) // #nosec G304 -- /proc/<pid>/net/<fixed table>
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(b)) {
			f := strings.Fields(line)
			if len(f) < 10 || !inodes[f[9]] {
				continue
			}
			if strings.HasPrefix(table, "tcp") && f[3] != "0A" ||
				strings.HasPrefix(table, "udp") && strings.Trim(f[2], "0:") != "" {
				continue
			}
			if a, ok := procAddr(f[1]); ok {
				addrs = append(addrs, a)
			}
		}
	}
	return addrs, nil
}

// procAddr is /proc/net's "0100007F:1F90" (each 32-bit word of the
// address in host order: little-endian) as host:port.
func procAddr(s string) (string, bool) {
	h, p, _ := strings.Cut(s, ":")
	b, err := hex.DecodeString(h)
	port, perr := strconv.ParseUint(p, 16, 16)
	if err != nil || perr != nil || len(b)%4 != 0 {
		return "", false
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	return net.JoinHostPort(net.IP(b).String(), strconv.FormatUint(port, 10)), true
}

// loopbackAddr: host:port's host is a loopback address ("*", 0.0.0.0
// and [::] are every interface).
func loopbackAddr(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return false
	}
	host, _, _ = strings.Cut(host, "%") // ss: 127.0.0.1%lo
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
