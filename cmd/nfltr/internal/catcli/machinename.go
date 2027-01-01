// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"cmp"
	"encoding/xml"
	"io"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"

	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/send/xfer"
)

// machineName is this computer as its person knows it, for whoever is outside
// the organisation: the door of a pairing, the question beside it, a look, a
// link (a test's own). It is the operating system's name, and the
// organisation's only when there is none. It is shown and decides nothing: a
// phone knows this computer by its address and that address's key.
var machineName = func() string {
	mac := ""
	if runtime.GOOS == "darwin" {
		if f, err := os.Open(macNames); err == nil {
			mac = macName(f)
			_ = f.Close()
		}
	}
	host, _ := os.Hostname()
	return nameOf(mac, host, func() string { n, _ := orgName("", false); return n })
}

// nameOf is the first of a Mac's name in System Settings, the host's and the
// organisation's that is one.
func nameOf(mac, host string, org func() string) string {
	if n := cmp.Or(shownName(mac), shownName(ownHost(host))); n != "" {
		return n
	}
	return cmp.Or(shownName(org()), "computer") // a phone takes no empty one
}

// ownHost is host without .local or a domain ("": it names no computer).
func ownHost(host string) string {
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	if host, _, _ = strings.Cut(host, "."); strings.EqualFold(host, "localhost") {
		return ""
	}
	return host
}

// shownName is s as inboxgrant.CheckName takes it ("": nothing is left of it).
func shownName(s string) string {
	s = xfer.Readable(strings.ToValidUTF8(s, ""))
	for len(s) > inboxgrant.MaxName {
		r := []rune(s)
		s = strings.TrimSpace(string(r[:len(r)-1]))
	}
	return s
}

// macNames is where macOS keeps the names given in System Settings, for every
// user to read.
const macNames = "/Library/Preferences/SystemConfiguration/preferences.plist"

// macName is the computer's name in r, macNames ("": it has none).
func macName(r io.Reader) string {
	d := xml.NewDecoder(io.LimitReader(r, 4<<20))
	var in []string // the keys of the dictionaries around this one
	key := ""
	for {
		t, err := d.Token()
		if err != nil {
			return ""
		}
		switch t := t.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "dict":
				in, key = append(in, key), ""
			case "key", "string":
				var s string
				if d.DecodeElement(&s, &t) != nil {
					return ""
				}
				if t.Name.Local == "key" {
					key = s
				} else if key == "ComputerName" && slices.Equal(in, []string{"", "System", "System"}) {
					return s
				}
			}
		case xml.EndElement:
			if t.Name.Local == "dict" && len(in) > 0 {
				in = in[:len(in)-1]
			}
		}
	}
}
