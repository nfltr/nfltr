// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"flag"
	"strings"
	"testing"
)

func TestRefusePlaintext(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		server string
		tls    bool
		refuse bool
	}{
		{"relay.example.com:8444", true, false},
		{"https://relay.example.com", false, false},
		{"127.0.0.1:8444", false, false},
		{"127.9.9.9:1", false, false},
		{"[::1]:8444", false, false},
		{"localhost:8444", false, false},
		{"http://127.0.0.1:8444", true, false},
		{"relay.example.com:8444", false, true},
		{"10.0.0.5:8444", false, true},
		{"0.0.0.0:8444", false, true},
		{"localhost.example.com:8444", false, true},
		{"127.0.0.1.example.com:8444", false, true},
		{"[fd00::1]:8444", false, true},
		{"http://relay.example.com", true, true},
	} {
		err := RefusePlaintext(c.server, c.tls)
		if (err != nil) != c.refuse {
			t.Errorf("%s, TLS %v: %v, want refused %v", c.server, c.tls, err, c.refuse)
		}
		if err != nil && (!strings.Contains(err.Error(), "drop --tls=false") || !strings.Contains(err.Error(), "nfltr login --relay HOST:PORT --cert-sha256 FINGERPRINT")) {
			t.Errorf("%s: %q does not say what to do", c.server, err)
		}
	}
}

// Every command with --server and --tls refuses as it parses.
func TestParseFlagsRefusesPlaintext(t *testing.T) {
	t.Parallel()
	for args, refuse := range map[string]bool{
		"--server=relay.example.com:8444 --tls=false": true,
		"--server=relay.example.com:8444":             false,
		"--server=127.0.0.1:8444 --tls=false":         false,
	} {
		fs := flag.NewFlagSet("nfltr x", flag.ContinueOnError)
		var said strings.Builder
		fs.SetOutput(&said)
		fs.String("server", "", "")
		fs.Bool("tls", true, "")
		if err := ParseFlags(fs, strings.Fields(args)); (err != nil) != refuse || refuse != strings.Contains(said.String(), "not on this machine") {
			t.Errorf("%s: %v, %q; want refused %v", args, err, said.String(), refuse)
		}
	}
}

// A relay's HTTP address without TLS is refused too: a code goes to it.
func TestParseFlagsRefusesAPlaintextProxyURL(t *testing.T) {
	//serial: the address is an environment variable
	t.Setenv("NFLTR_PROXY_URL", "http://relay.example.com:8444")
	fs := flag.NewFlagSet("nfltr x", flag.ContinueOnError)
	var said strings.Builder
	fs.SetOutput(&said)
	fs.String("server", "relay.example.com:8443", "")
	fs.Bool("tls", true, "")
	if err := ParseFlags(fs, nil); err == nil || !strings.Contains(said.String(), "not on this machine") {
		t.Errorf("%v, %q; want refused", err, said.String())
	}
}
