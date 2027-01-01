// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package relayname names a relay in what an organisation's root or a
// person's key signs for it, so that what one relay was sent counts at no
// other. The client fills the name in from the connection it authenticated,
// never from what the relay says; the relay takes only its own names.
//
// The one rule, for both sides:
//
//   - A relay whose certificate was verified for a public name is named by
//     it: the DNS name in lower case and punycode without a trailing dot, or
//     the IP address in its shortest form. The port is no part of it: a
//     certificate proves none.
//   - Any other relay is named by its certificate, "sha256:" and the hex
//     fingerprint: one trusted by its pin, or reached by a name that relays
//     on different networks may share (Public says which).
//
// A relay under several names takes each of them.
package relayname

import (
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/idna"

	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// private are the DNS suffixes no public registry gives to one owner: the
// special-use names (RFC 6761, 6762, 8375), ICANN's internal, and the
// suffixes ICANN withholds because private networks use them.
var private = []string{"localhost", "local", "internal", "home.arpa", "lan", "home", "corp", "mail"}

// sharedCGN is RFC 6598's address space, which netip does not call private.
var sharedCGN = netip.MustParsePrefix("100.64.0.0/10")

// Public is host ("host", "host:port", "[v6]:port") as the rule writes it,
// and whether it can name one relay only. A single label, a private
// suffix, and a loopback, private, link-local or shared address cannot.
func Public(host string) (string, bool) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		return ip.String(), ip.IsGlobalUnicast() && !ip.IsPrivate() && !sharedCGN.Contains(ip)
	}
	host, err := idna.Lookup.ToASCII(strings.TrimSuffix(host, "."))
	if err != nil {
		return "", false
	}
	dot := strings.LastIndexByte(host, '.')
	if dot <= 0 || strings.Trim(host[dot+1:], "0123456789") == "" { // "127.1" is an address to some resolvers
		return host, false
	}
	for _, p := range private {
		if host == p || strings.HasSuffix(host, "."+p) {
			return host, false
		}
	}
	return host, true
}

// OfCertificate names the relay that proved the certificate der.
func OfCertificate(der []byte) string { return "sha256:" + relaytrust.Fingerprint(der) }

// BindMessage is what an organisation's root signs to bind orgID to account
// at relay.
func BindMessage(relay, orgID, account string) []byte {
	return []byte("nfltr-relay-org-bind-v2\x00" + relay + "\x00" + orgID + "\x00" + account)
}

// LinkMessage is what a joined device signs with its organisation key to
// link its machine machineID at relay to its person.
func LinkMessage(relay, orgID, machineID string) []byte {
	return []byte("nfltr-relay-person-link-v2\x00" + relay + "\x00" + orgID + "\x00" + machineID)
}
