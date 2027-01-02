// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfltrtestbin

import (
	"net"
	"os"
	"strconv"
	"testing"
)

// TestListenAddrsNamesEveryInterface: the listing RequireLoopbackListeners
// judges names a listener on every interface as such, and loopback ones as
// loopback.
func TestListenAddrsNamesEveryInterface(t *testing.T) {
	all, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer all.Close()
	lo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lo.Close()
	addrs, err := listenAddrs(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	allPort, loPort := strconv.Itoa(all.Addr().(*net.TCPAddr).Port), strconv.Itoa(lo.Addr().(*net.TCPAddr).Port)
	var sawAll, sawLo bool
	for _, a := range addrs {
		_, port, _ := net.SplitHostPort(a)
		switch port {
		case allPort:
			sawAll = true
			if loopbackAddr(a) {
				t.Errorf("%s (every interface) judged loopback", a)
			}
		case loPort:
			sawLo = true
			if !loopbackAddr(a) {
				t.Errorf("%s judged not loopback", a)
			}
		}
	}
	if !sawAll || !sawLo {
		t.Fatalf("listeners %v miss :%s or 127.0.0.1:%s", addrs, allPort, loPort)
	}
	for _, a := range []string{"0.0.0.0:1", "[::]:1", "*:1", "192.168.1.2:1"} {
		if loopbackAddr(a) {
			t.Errorf("%s judged loopback", a)
		}
	}
	for _, a := range []string{"127.0.0.1:1", "[::1]:1", "localhost:1", "127.0.0.1%lo:1"} {
		if !loopbackAddr(a) {
			t.Errorf("%s judged not loopback", a)
		}
	}
}

// TestProcAddr: /proc/net's addresses (32-bit words little-endian) read
// as host:port.
func TestProcAddr(t *testing.T) {
	for in, want := range map[string]string{
		"0100007F:1F90":                         "127.0.0.1:8080",
		"00000000:0050":                         "0.0.0.0:80",
		"00000000000000000000000001000000:0050": "[::1]:80",
		"00000000000000000000000000000000:0050": "[::]:80",
	} {
		if got, ok := procAddr(in); !ok || got != want {
			t.Errorf("procAddr(%q) = %q, %v, want %q", in, got, ok, want)
		}
	}
}
