// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package localnames

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
)

// DefaultDNS is the stub's address: an unprivileged port on loopback,
// which both systemd-resolved (DNS=ip:port) and macOS resolver(5) (port)
// can name.
const DefaultDNS = "127.0.0.1:5053"

// OSConfig is the one-time privileged install's file for goos (D3): the
// path under root ("/" the machine's) and its content, which sends only
// nfltr.internal to the stub at dns; ok false where nfltr has none yet
// (windows: an NRPT rule).
func OSConfig(goos, root, dns string) (path string, content []byte, ok bool) {
	host, port, err := net.SplitHostPort(dns)
	if err != nil {
		return "", nil, false
	}
	switch goos {
	case "linux": // systemd-resolved routing domain
		return filepath.Join(root, "etc/systemd/resolved.conf.d/nfltr.conf"),
			[]byte("[Resolve]\nDNS=" + dns + "\nDomains=~nfltr.internal\n"), true
	case "darwin": // resolver(5): every app through the system resolver
		return filepath.Join(root, "etc/resolver/nfltr.internal"),
			[]byte("nameserver " + host + "\nport " + port + "\n"), true
	}
	return "", nil, false
}

// Installed is whether goos's file under root sends nfltr.internal to dns:
// apps on this machine then resolve the names themselves; else only
// nfltr's own clients and an explicit resolver do (nfltr status says so).
func Installed(goos, root, dns string) bool {
	path, want, ok := OSConfig(goos, root, dns)
	if !ok {
		return false
	}
	got, err := os.ReadFile(path) // #nosec G304 -- a fixed system path under root
	return err == nil && bytes.Equal(got, want)
}
