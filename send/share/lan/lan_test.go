// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package lan

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

func prefixes(s ...string) (out []netip.Prefix) {
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

// TestNumberNamesTheSender: a receiver on the sender's network finds its
// address and port from the number, whatever the prefix's length.
func TestNumberNamesTheSender(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ sender, receiver, number, to string }{
		{"192.168.1.37/24", "192.168.1.5/24", "370", "192.168.1.37:28700"},
		{"192.168.1.1/24", "192.168.1.5/24", "10", "192.168.1.1:28700"},
		{"192.168.1.254/24", "192.168.1.5/24", "2540", "192.168.1.254:28700"},
		{"10.200.3.4/8", "10.1.1.1/8", "131079720", "10.200.3.4:28700"},
		{"172.20.10.2/28", "172.20.10.1/28", "20", "172.20.10.2:28700"},
		{"169.254.7.9/16", "169.254.200.1/16", "18010", "169.254.7.9:28700"},
	} {
		n, err := Number(netip.MustParsePrefix(c.sender), FirstPort)
		if err != nil || n != c.number {
			t.Errorf("%s: number %q, %v; want %s", c.sender, n, err, c.number)
			continue
		}
		cs, err := candidates(n, prefixes(c.receiver))
		if err != nil || len(cs) != 1 || cs[0].to.String() != c.to || cs[0].from != netip.MustParsePrefix(c.receiver).Addr() {
			t.Errorf("%s: %v, %v; want %s", n, cs, err, c.to)
		}
	}
	if n, err := Number(netip.MustParsePrefix("192.168.1.37/24"), FirstPort+9); err != nil || n != "379" {
		t.Errorf("last port: %q, %v", n, err)
	}
}

// TestCandidatesStayLocal: whatever number a code has, the receiver dials
// only hosts of its own private networks: never the internet, loopback,
// itself, a network's address or its broadcast (StaysLocal).
func TestCandidatesStayLocal(t *testing.T) {
	t.Parallel()
	own := prefixes("8.8.8.8/24", "127.0.0.1/8", "100.64.0.3/10", "192.168.1.5/24", "10.0.0.7/16", "fd00::1/64", "192.168.1.6/32", "0.0.0.0/0", "172.16.0.1/12")
	for n := range uint64(3000) {
		for _, x := range []uint64{n, n * 7919, 1<<32*10 + n, 1<<63 + n} {
			cs, err := candidates(strings.TrimSpace(itoa(x)), own)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range cs {
				a := c.to.Addr()
				if !a.IsPrivate() || c.to.Port() < FirstPort || c.to.Port() >= FirstPort+ports {
					t.Fatalf("number %d dials %v", x, c.to)
				}
				if slices.ContainsFunc(own, func(p netip.Prefix) bool { return p.Addr() == a || p.Masked().Addr() == a }) {
					t.Fatalf("number %d dials %v, this device's own or a network's", x, c.to)
				}
				if a == netip.MustParseAddr("192.168.1.255") || a == netip.MustParseAddr("10.0.255.255") {
					t.Fatalf("number %d dials the broadcast address %v", x, a)
				}
			}
		}
	}
	if cs, _ := candidates("50", own); slices.ContainsFunc(cs, func(c candidate) bool { return c.to.Addr() == netip.MustParseAddr("192.168.1.5") }) {
		t.Error("dials itself")
	}
	if _, err := candidates("370", prefixes("8.8.8.8/24", "127.0.0.1/8")); !errors.Is(err, ErrNoNetwork) {
		t.Errorf("no private network: %v, want ErrNoNetwork", err)
	}
}

func itoa(x uint64) string {
	var b []byte
	for ; x > 0; x /= 10 {
		b = append([]byte{byte('0' + x%10)}, b...)
	}
	return "0"[:1-min(len(b), 1)] + string(b)
}

// TestCode: a drawn code and its link read back; what is no local code is
// left to the share codes' own parser, which says to update when the form
// is not on.
func TestCode(t *testing.T) {
	t.Parallel()
	code, link, pw, err := NewCode("370")
	if err != nil || !strings.HasPrefix(code, "L370-") || link != "https://ferry.nfltr.xyz/l#l"+code[1:] {
		t.Fatalf("%q %q %v", code, link, err)
	}
	words := strings.TrimPrefix(code, "L370-")
	for _, s := range []string{code, "l" + code[1:], link, " " + strings.ToUpper(code) + ". ", "L 370 " + strings.ReplaceAll(words, "-", " "), "l-370-" + words, "<" + link + ">"} {
		n, got, ok := ParseCode(s)
		if !ok || n != "370" || string(got) != string(pw) {
			t.Errorf("%q: %q %q %v", s, n, got, ok)
		}
	}
	for _, s := range []string{"", "l", "l370", "l0-" + words, "370-" + words, "l370-" + words + "-able", "m370-" + words, "light-370-" + words, "lemon-memory-toast-beyond",
		"https://ferry.nfltr.xyz/s#" + code, "https://ferry.nfltr.xyz/l#370-" + words, "https://evil.example/l#" + code, "http://ferry.nfltr.xyz/l#" + code, "https://ferry.nfltr.xyz/l?x#" + code} {
		if n, _, ok := ParseCode(s); ok {
			t.Errorf("%q read as a local code, number %q", s, n)
		}
	}
	for _, s := range []string{code, link} { // an app without the form
		if _, _, err := anonshare.ParseCode(s); !errors.Is(err, anonshare.ErrUpdate) {
			t.Errorf("the share codes' parser says %v of a local code, want ErrUpdate", err)
		}
	}
}
