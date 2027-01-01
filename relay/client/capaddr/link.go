// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package capaddr

import (
	"errors"
	"strings"
)

// LinkBase starts the https form of an address of a machine's inbox:
//
//	https://ferry.nfltr.xyz/i#<kind><version>.<address>
//
// Everything after the # is a secret, and no browser sends it to a server.
const LinkBase = "https://ferry.nfltr.xyz/i#"

// LinkVersion is the only version of the form this package reads and writes.
const LinkVersion = "1"

// LinkKind says what a link is for: the letter before its version.
type LinkKind byte

// The kinds: files are downloaded from the machine, or sent to it.
const (
	LinkGet LinkKind = 'g'
	LinkPut LinkKind = 'p'
)

// ParseLink's errors. None quotes the text: it may hold a secret.
var (
	ErrNotLink   = errors.New("that is not a link of an nfltr inbox (" + LinkBase + "...)")
	ErrLinkNewer = errors.New("that link is from a newer nfltr: run nfltr update, then use it again")
	ErrLinkCut   = errors.New("that link is not whole: copy it again, to its last character")
)

// Link is a's https form, for kind.
func Link(kind LinkKind, a Address) (string, error) {
	s, err := Format(a)
	if err != nil {
		return "", err
	}
	return LinkBase + string(rune(kind)) + LinkVersion + "." + s, nil
}

// ParseLink reads a link offline; spaces around it are dropped. Its error is
// ErrNotLink for any other text (a bare address too), ErrLinkNewer for a kind,
// a version or an address this package does not read, ErrLinkCut for an
// address that lost or changed a character.
func ParseLink(s string) (LinkKind, Address, error) {
	f, ok := strings.CutPrefix(strings.TrimSpace(s), LinkBase)
	if !ok {
		return 0, Address{}, ErrNotLink
	}
	form, text, dot := strings.Cut(f, ".")
	switch {
	case len(form) < 2 || form[0] < 'a' || form[0] > 'z' || strings.Trim(form[1:], "0123456789") != "":
		return 0, Address{}, ErrLinkCut
	case !dot && form[1:] == LinkVersion:
		return 0, Address{}, ErrLinkCut
	case form[1:] != LinkVersion, LinkKind(form[0]) != LinkGet && LinkKind(form[0]) != LinkPut:
		return 0, Address{}, ErrLinkNewer
	}
	a, err := Parse(text)
	switch {
	case errors.Is(err, ErrVersion):
		return 0, Address{}, ErrLinkNewer
	case err != nil:
		return 0, Address{}, ErrLinkCut
	}
	return LinkKind(form[0]), a, nil
}
