// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package lan carries a share between two devices on one network that
// reach no relay (relaycore/spec/LocalClaim.tla, then ShareAddr.tla with
// Local). It is the relay's part of a share, done by the two devices: a
// mailbox for the pairing and the share's words, and the nf1 sessions of
// the share's one address. The pairing (anonshare), the address (nf1) and
// the transfer (send/xfer) are those of a share at a relay, unchanged.
//
// Nothing is announced on the network. The code's number names the sender:
// its host number on its network, then a digit for its port (Number). The
// receiver puts it behind the prefix of each network it is on and dials
// those hosts (Dial), unicast. One QUIC connection (link's quiclink) holds
// everything: a stream of BoxProto is the mailbox, each stream of
// DataProto one nf1 session. Its own TLS is unauthenticated, as a relay's
// word is to the two devices: what goes through is sealed between them.
//
// What the relay enforces for a share, the sender does here (Listener): the
// first stream that brings a PAKE is the one claim of the code, every other
// is told the code is used; data streams are taken only on the claimer's
// connection; an unclaimed code ends after anonshare.Unclaimed; and at most
// maxWaiting connections wait, each helloWait at most.
package lan

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// Host is the relay host of a local share's nf1 address: a name that never
// resolves (RFC 6761 6.4), so the address can be dialled nowhere else, and
// the only one the receiver takes (send/share.Claim's relays).
const Host = "lan.invalid"

// The stream headers.
const (
	BoxProto  = "nfltr-lan-box/1"
	DataProto = "nfltr-lan-nf1/1"
)

// The sender's UDP port is FirstPort plus the code's last digit.
const (
	FirstPort = 28700
	ports     = 10
)

var (
	// ErrNoNetwork: this device is on no private IPv4 network.
	ErrNoNetwork = errors.New("this device is on no local network: join the Wi-Fi the other device is on, then try again")
	// ErrNotFound: no host the code names on this device's networks answered.
	ErrNotFound = errors.New("no device with this code answered on this network: join the Wi-Fi the sender is on, check the code, and keep the sender's app open; a guest Wi-Fi may keep its devices apart, so use another one")
	// ErrElsewhere: the code's number is no other host of a network this
	// device is on: the sender is on another one. Nothing was dialled.
	ErrElsewhere = errors.New("this code is from another network than this device's: join the Wi-Fi the sender is on, then try the code again")
	// ErrRefused: the system lets this program reach no device on the local
	// network (iOS, macOS: Local Network; Android: Nearby devices).
	ErrRefused = errors.New("this device's settings do not let this program use the local network: allow it there, then try again")
	// ErrGone: the other device's connection ended without its CLOSE.
	ErrGone = errors.New("the connection to the other device on the local network ended")
)

// Number is the code's number of a sender at p's address and port: its
// host number on its network, then the port's digit.
func Number(p netip.Prefix, port int) (string, error) {
	if !usable(p) || port < FirstPort || port >= FirstPort+ports {
		return "", ErrNoNetwork
	}
	return strconv.FormatUint(uint64(u32(p.Addr())&^mask(p.Bits()))*ports+uint64(port-FirstPort), 10), nil // #nosec G115 -- port is in range, checked above
}

// candidates are the addresses number names on the networks of own: never
// one of this device's own, a network's own or its broadcast address.
func candidates(number string, own []netip.Prefix) ([]candidate, error) {
	n, err := strconv.ParseUint(number, 10, 64)
	if err != nil {
		return nil, ErrNotFound
	}
	mine := map[netip.Addr]bool{}
	for _, p := range own {
		mine[p.Addr().Unmap()] = true
	}
	host, port := n/ports, uint16(FirstPort+n%ports) // #nosec G115 -- below FirstPort+ports
	seen := map[netip.Addr]bool{}
	var out []candidate
	networks := 0
	for _, p := range own {
		if !usable(p) {
			continue
		}
		networks++
		low := ^mask(p.Bits())
		if host == 0 || host >= uint64(low) {
			continue
		}
		a := v4(u32(p.Addr())&mask(p.Bits()) | uint32(host)) // #nosec G115 -- below low
		if mine[a] || seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, candidate{from: p.Addr().Unmap(), to: netip.AddrPortFrom(a, port)})
	}
	if networks == 0 {
		return nil, ErrNoNetwork
	}
	return out, nil
}

// candidate is one host to dial, and this device's address on its network.
type candidate struct {
	from netip.Addr
	to   netip.AddrPort
}

// usable: p is an address of a local network this package serves: IPv4,
// private or link-local, with hosts beside it.
func usable(p netip.Prefix) bool {
	a := p.Addr().Unmap()
	return a.Is4() && (a.IsPrivate() || a.IsLinkLocalUnicast()) && p.Bits() >= 8 && p.Bits() <= 30
}

func mask(bits int) uint32 { return ^uint32(0) << (32 - bits) }

func u32(a netip.Addr) uint32 {
	b := a.Unmap().As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func v4(u uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(u >> 24), byte(u >> 16), byte(u >> 8), byte(u)}) // #nosec G115 -- each byte of it
}

// linkPrefix is a local code's link before the code's number: the path
// letter and the code's letter that the code grammar reserves for it
// (anonshare.ParseShareLink, ParseCode: an app without this form reads
// "update the app" and spends nothing).
const linkPrefix = "https://" + anonshare.LinkHost + "/l#l"

// NewCode draws the code of a sender with number, L<number>-<word>-<word>-<word>
// (a capital, since an l reads as a 1; a code is read in any case),
// its link and its password (anonshare.NewCode's words).
func NewCode(number string) (code, link string, password []byte, err error) {
	c, pw, err := anonshare.NewCode(number)
	if err != nil {
		return "", "", nil, fmt.Errorf("lan: %w", err)
	}
	return "L" + c, linkPrefix + c, pw, nil
}

// ParseCode reads a local code or its link, as anonshare.ParseCode reads a
// share's: by the same grammar, behind the letter. ok is false for
// anything else, which is anonshare.ParseCode's to read or refuse.
func ParseCode(s string) (number string, password []byte, ok bool) {
	s = strings.TrimFunc(s, notAlnum)
	if rest, link := strings.CutPrefix(s, linkPrefix); link {
		n, pw, err := anonshare.ParseShareLink(anonshare.ShareLink(rest))
		return n, pw, err == nil
	}
	if s == "" || s[0] != 'l' && s[0] != 'L' {
		return "", nil, false
	}
	rest := strings.TrimLeftFunc(s[1:], notAlnum)
	if rest == "" || rest[0] < '0' || rest[0] > '9' {
		return "", nil, false
	}
	n, pw, err := anonshare.ParseCode(rest)
	return n, pw, err == nil
}

// Form: s is written as a local code (the letter, then a number) or its
// link, whether or not ParseCode reads it.
func Form(s string) bool {
	s = strings.TrimFunc(s, notAlnum)
	if strings.HasPrefix(s, "https://"+anonshare.LinkHost+"/l") {
		return true
	}
	if s == "" || s[0] != 'l' && s[0] != 'L' {
		return false
	}
	rest := strings.TrimLeftFunc(s[1:], notAlnum)
	return rest != "" && rest[0] >= '0' && rest[0] <= '9'
}

func notAlnum(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }
