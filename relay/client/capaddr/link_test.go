// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package capaddr

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestLinkRoundTrip(t *testing.T) {
	t.Parallel()
	a := fixedAddress(t)
	for _, k := range []LinkKind{LinkGet, LinkPut} {
		s, err := Link(k, a)
		if err != nil {
			t.Fatal(err)
		}
		if s != "https://ferry.nfltr.xyz/i#"+string(rune(k))+"1."+a.String() {
			t.Errorf("the link is %s", s)
		}
		// What a browser sends of it: no part of the secret.
		u, err := url.Parse(s)
		if err != nil || u.Host != "ferry.nfltr.xyz" || u.RequestURI() != "/i" || u.EscapedFragment() != u.Fragment {
			t.Errorf("%s: requests %q, fragment %q, %v", s, u.RequestURI(), u.EscapedFragment(), err)
		}
		if gk, ga, err := ParseLink("\n " + s + " \n"); err != nil || gk != k || ga != a {
			t.Errorf("ParseLink = %c, %v, %v", gk, ga, err)
		}
	}
	if s, err := Link(LinkGet, Address{}); err == nil {
		t.Errorf("a link of no address: %s", s)
	}
}

func TestLinkRefusals(t *testing.T) {
	t.Parallel()
	addr := fixedAddress(t).String()
	whole := LinkBase + "g1." + addr
	newer := encode(append([]byte{Version + 1}, payload(t)[1:]...))
	type row struct {
		in   string
		want error
	}
	rows := []row{
		{"", ErrNotLink}, {addr, ErrNotLink}, {"hello", ErrNotLink},
		{"https://ferry.nfltr.xyz/s#g1." + addr, ErrNotLink},
		{"http://ferry.nfltr.xyz/i#g1." + addr, ErrNotLink},
		{"https://ferry.nfltr.xyz.example.com/i#g1." + addr, ErrNotLink},
		{"https://ferry.nfltr.xyz/i?#g1." + addr, ErrNotLink},
		{LinkBase + "g2." + addr, ErrLinkNewer}, {LinkBase + "g10." + addr, ErrLinkNewer}, {LinkBase + "p2", ErrLinkNewer},
		{LinkBase + "x1." + addr, ErrLinkNewer}, {LinkBase + "x1.anything", ErrLinkNewer},
		{LinkBase + "g1." + newer, ErrLinkNewer},
		{LinkBase + addr, ErrLinkCut}, {LinkBase + "g." + addr, ErrLinkCut}, {LinkBase + "G1." + addr, ErrLinkCut},
		{whole + "a", ErrLinkCut}, {strings.Replace(whole, "nf1a", "nf1b", 1), ErrLinkCut},
	}
	for i := len(LinkBase); i < len(whole); i++ { // cut anywhere
		rows = append(rows, row{whole[:i], ErrLinkCut})
	}
	for _, r := range rows {
		k, a, err := ParseLink(r.in)
		if !errors.Is(err, r.want) || k != 0 || a != (Address{}) {
			t.Errorf("ParseLink(%q) = %c, %v, %v; want %v", r.in, k, a, err, r.want)
		}
		if err != nil && strings.Contains(err.Error(), addr[len(addr)-20:]) {
			t.Errorf("the error quotes the secret: %v", err)
		}
	}
}
