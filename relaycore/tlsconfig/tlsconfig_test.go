// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tlsconfig

import (
	"crypto/tls"
	"net"
	"reflect"
	"testing"

	"github.com/nfltr/nfltr/relaycore/platform/readahead"
)

func TestRefusePlaintextOffLoopback(t *testing.T) {
	for listen, refused := range map[string]bool{"127.0.0.1": false, "::1": false, "127.0.0.2": false, "0.0.0.0": true, "": true, "192.168.1.10": true, "localhost": true, "::": true} {
		if got := RefusePlaintext(listen) != nil; got != refused {
			t.Errorf("RefusePlaintext(%q) refused=%v, want %v", listen, got, refused)
		}
	}
}

func TestWrapListenerNilConfig(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck
	if WrapListener(l, nil) != l || WrapGRPCListener(l, nil) != l {
		t.Fatal("a nil config wraps the listener")
	}
}

// WrapListener's TLS reads its socket through readahead: without it, Linux
// never grows a TLS reader's window (platform/readahead).
func TestWrapListenerReadsAhead(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wl := WrapListener(l, &tls.Config{MinVersion: tls.VersionTLS13})
	defer wl.Close() //nolint:errcheck
	go func() {
		if c, err := net.Dial("tcp", l.Addr().String()); err == nil {
			_ = c.Close()
		}
	}()
	c, err := wl.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	tc, ok := c.(*tls.Conn)
	if !ok {
		t.Fatalf("Accept gave %T, want *tls.Conn", c)
	}
	raw := reflect.ValueOf(tc.NetConn()).Elem().FieldByName("Conn") // tlsbatch's write batching, then the socket
	if _, ok := raw.Interface().(*readahead.Conn); !ok {
		t.Fatalf("TLS reads %s, want *readahead.Conn", raw.Type())
	}
}
