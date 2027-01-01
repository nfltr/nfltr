// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package localnames

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/internal/platform/svcname"
)

// stub starts a Server answering pg in db (port 5432) and echoing every
// connection Open gets; listen binds the listeners.
func stub(t *testing.T, listen func(network, addr string) (net.Listener, error)) (*Server, *net.Resolver) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	s, err := Start(ctx, Config{
		Org: "acme", DNS: "127.0.0.1:0", Listen: listen,
		Lookup: func(_ context.Context, n svcname.Name) (int, error) {
			switch n {
			case svcname.Name{Where: "db", Service: "pg"}:
				return 5432, nil
			case svcname.Name{Where: "db", Service: "bad"}: // a relay label out of range
				return 70000, nil
			}
			return 0, ErrNoService
		},
		Open: func(ctx context.Context, _ svcname.Name, ln net.Listener) {
			context.AfterFunc(ctx, func() { _ = ln.Close() })
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", s.DNSAddr())
	}}
	return s, r
}

// eaddrnotavail fakes a machine where 127.77/16 is not on lo (macOS
// without the lo0 aliases).
func eaddrnotavail(network, addr string) (net.Listener, error) {
	if ap, err := netip.ParseAddrPort(addr); err == nil && ap.Addr() != netip.MustParseAddr("127.0.0.1") {
		return nil, &net.OpError{Op: "listen", Net: network, Err: syscall.EADDRNOTAVAIL}
	}
	return net.Listen(network, addr)
}

// TestResolveAndConnect: pg.db.acme.nfltr.internal resolves (through the
// stub, never the host's resolver) to its own address, where a listener
// already serves it; with no address of its own (the fallback) it is
// 127.0.0.1 on a port of its own. Unknown services and other
// organisations' names do not exist; names outside nfltr.internal are
// refused.
func TestResolveAndConnect(t *testing.T) {
	ctx, cancel := stalltest.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for _, c := range []struct {
		name     string
		listen   func(string, string) (net.Listener, error)
		ip       string
		realPort bool
	}{
		// 127.77.0.1:5432 may be taken or absent here: the fallback is
		// the path every machine can run; the own-address path binds a
		// free port by faking only the bind.
		{"own address", func(n, a string) (net.Listener, error) {
			if ap := netip.MustParseAddrPort(a); ap.Addr() == netip.MustParseAddr("127.77.0.1") {
				return net.Listen(n, "127.0.0.1:0") // stands in for 127.77.0.1:5432
			}
			return eaddrnotavail(n, a)
		}, "127.77.0.1", false},
		{"fallback", eaddrnotavail, "127.0.0.1", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, r := stub(t, c.listen)
			ips, err := r.LookupHost(ctx, "pg.db.acme.nfltr.internal")
			if err != nil || len(ips) != 1 || ips[0] != c.ip {
				t.Fatalf("lookup: %v %v, want %s", ips, err, c.ip)
			}
			ms := s.Mappings()
			if len(ms) != 1 || ms[0].Port != 5432 {
				t.Fatalf("mappings %+v", ms)
			}
			conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(ms[0].Addr.Port()))))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close() //nolint:errcheck
			_, _ = conn.Write([]byte("hi"))
			buf := make([]byte, 2)
			if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hi" {
				t.Fatalf("echo %q %v", buf, err)
			}
			if again, _ := r.LookupHost(ctx, "PG.db.acme.nfltr.internal."); len(again) != 1 || again[0] != c.ip || len(s.Mappings()) != 1 {
				t.Fatalf("second lookup %v, %d mappings: want the same address, one listener", again, len(s.Mappings()))
			}
			for _, name := range []string{"redis.db.acme.nfltr.internal", "pg.db.other.nfltr.internal", "db.acme.nfltr.internal"} {
				_, err := r.LookupHost(ctx, name)
				if de, ok := errors.AsType[*net.DNSError](err); !ok || !de.IsNotFound {
					t.Errorf("%s: %v, want not found", name, err)
				}
			}
			if _, err := r.LookupHost(ctx, "example.com"); err == nil {
				t.Errorf("example.com resolved through the stub")
			}
		})
	}
}

// TestOSConfig: the install's file per OS, under a test root (never this
// machine's /etc), and Installed only when it is exactly that file.
func TestOSConfig(t *testing.T) {
	root := t.TempDir()
	for goos, want := range map[string]string{
		"linux":  "[Resolve]\nDNS=127.0.0.1:5053\nDomains=~nfltr.internal\n",
		"darwin": "nameserver 127.0.0.1\nport 5053\n",
	} {
		path, content, ok := OSConfig(goos, root, DefaultDNS)
		if !ok || string(content) != want {
			t.Fatalf("%s: %q %v", goos, content, ok)
		}
		if Installed(goos, root, DefaultDNS) {
			t.Fatalf("%s: installed before the file exists", goos)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if !Installed(goos, root, DefaultDNS) || Installed(goos, root, "127.0.0.1:5054") {
			t.Fatalf("%s: Installed wrong", goos)
		}
	}
	if _, _, ok := OSConfig("windows", root, DefaultDNS); ok {
		t.Fatal("windows has no install yet")
	}
}

// TestPortOutOfRangeRefused: a relay's port label outside 1-65535 maps
// nothing (it is not truncated to another port).
func TestPortOutOfRangeRefused(t *testing.T) {
	s, _ := stub(t, net.Listen)
	if m, err := s.ensure(svcname.Name{Where: "db", Service: "bad"}); err == nil {
		t.Fatalf("port 70000 mapped: %+v", m)
	}
}
