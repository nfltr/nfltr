// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// An inbox from before links ends the session in place of its word on them:
// cp says so, with the two ways on. The same on a later session of a cp that
// had the word is a cut.
func TestLinkHello(t *testing.T) {
	t.Parallel()
	if err := linkHello(strings.NewReader(push.LinkHello+"more"), false); err != nil {
		t.Fatalf("ours: %v", err)
	}
	old := linkHello(strings.NewReader(""), false)
	if old != errNoLinks { //nolint:errorlint // the value itself
		t.Fatalf("an older inbox: %v", old)
	}
	for _, w := range []string{"too old to make a link", "nothing was sent", "nfltr update", "without --link"} {
		if !strings.Contains(old.Error(), w) {
			t.Errorf("%q lacks %q", old, w)
		}
	}
	if err := linkHello(strings.NewReader(""), true); err != io.EOF { //nolint:errorlint // the value itself
		t.Fatalf("a later session that ends: %v", err)
	}
	if err := linkHello(strings.NewReader(strings.Repeat("x", 40)), false); err != errRecvVersion { //nolint:errorlint // the value itself
		t.Fatalf("another word: %v", err)
	}
}

// cp --link prints the link alone on stdout. The files landed and no link
// came: exit 4, no link on stdout, and the event says both and what to run
// on the other machine. No event ever holds the address.
func TestSayLink(t *testing.T) {
	t.Parallel()
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	addr, err := capaddr.Format(l.Address())
	if err != nil {
		t.Fatal(err)
	}
	web, err := capaddr.Link(capaddr.LinkGet, l.Address())
	if err != nil {
		t.Fatal(err)
	}
	good := func(once bool) *xfer.Link {
		return &xfer.Link{Address: addr, Expires: time.Now().Add(time.Hour).Unix(), Downloads: 20, Once: once, Item: 3}
	}
	for name, c := range map[string]struct {
		link        *xfer.Link
		once, plain bool
		out         string // on stdout, alone
		want        []string
	}{
		"a link":                   {link: good(false), out: web},
		"its address":              {link: good(false), plain: true, out: addr},
		"for one device":           {link: good(true), once: true, out: web},
		"for more than one device": {link: good(false), once: true, want: []string{"the files arrived", "another kind of link"}},
		"why not":                  {link: &xfer.Link{Item: 3, Error: "the relay does not serve it yet"}, want: []string{"the files arrived", "the relay does not serve it yet", "nfltr inbox send 3"}},
		"none":                     {want: []string{"the files arrived", "nfltr inbox send"}},
		"something else":           {link: &xfer.Link{Address: "https://example.test/x", Item: 3}, want: []string{"the files arrived", "sent something else"}},
		"something else, plain":    {link: &xfer.Link{Address: "https://example.test/x", Item: 3}, plain: true, want: []string{"the files arrived", "sent something else"}},
		"no address, plain":        {link: &xfer.Link{Address: "example.test/x", Item: 3}, plain: true, want: []string{"the files arrived", "sent something else"}},
	} {
		var out, ev bytes.Buffer
		o := SessionOptions{Events: &Events{W: &ev, Format: FormatJSON}, stdout: &out, once: c.once, plainLink: c.plain}
		code := sayLink(o, c.link)
		if want := c.out + "\n"; c.out != "" && (code != 0 || out.String() != want) || c.out == "" && (code != 4 || out.Len() > 0) {
			t.Errorf("%s: exit %d, %d bytes on stdout", name, code, out.Len())
		}
		for _, w := range c.want {
			if !strings.Contains(ev.String(), w) {
				t.Errorf("%s: event %q lacks %q", name, ev.String(), w)
			}
		}
		if strings.Contains(ev.String(), "nf1") || strings.Contains(ev.String(), "example.test") {
			t.Errorf("%s: an event holds what the other machine sent as the link", name)
		}
	}
}

// What stderr says beside a link: whether a browser opens it (the page
// reaches nfltr.xyz and the relays under it alone), and that one for one device is.
func TestPrintLinkSays(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		relay       string
		once, plain bool
		want        string
		not         string
	}{
		"ours":           {relay: "us.nfltr.xyz", want: "20 downloads. Whoever has it can download, with no account: in a browser, or with nfltr receive"},
		"our own host":   {relay: "nfltr.xyz", want: "in a browser, or with nfltr receive"},
		"another relay":  {relay: "relay.example.com", want: "a browser cannot: its relay is relay.example.com"},
		"one like ours":  {relay: "evilnfltr.xyz", want: "a browser cannot"},
		"the address":    {relay: "us.nfltr.xyz", plain: true, want: "with nfltr receive, then paste it", not: "browser"},
		"for one device": {relay: "us.nfltr.xyz", once: true, want: "The first that accepts it downloads", not: "20 downloads"},
	} {
		l, _, err := nf1.Mint(c.relay)
		if err != nil {
			t.Fatal(err)
		}
		addr, _ := capaddr.Format(l.Address())
		var out, said bytes.Buffer
		if err := PrintLink(&out, &said, xfer.Link{Address: addr, Expires: 1, Downloads: 20, Once: c.once}, c.plain, "nas", "there", "with: x"); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(said.String(), c.want) || c.not != "" && strings.Contains(said.String(), c.not) || strings.Contains(said.String(), "nf1q") || strings.Contains(said.String(), addr) {
			t.Errorf("%s: %q, want %q and not %q", name, said.String(), c.want, c.not)
		}
	}
}

const signedExample = "https://files.example.com/b/a%20b.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=20270101T000000Z&X-Amz-Expires=604800&X-Amz-Signature=5ec2e7"

// A link straight from a bucket: what is said beside it goes by the URL, whose
// end is the store's, and not by what the other machine says of it. Anything
// else in its place is not printed.
func TestSayLinkStraightFromTheBucket(t *testing.T) {
	t.Parallel()
	ends := time.Date(2027, 1, 8, 0, 0, 0, 0, time.UTC)
	var out, said bytes.Buffer
	if err := PrintLink(&out, &said, xfer.Link{Address: signedExample, Expires: ends.Add(30 * 24 * time.Hour).Unix(), Item: 3}, false, "nas", "there", "with: x"); err != nil || out.String() != signedExample+"\n" {
		t.Fatalf("%v, %q", err, out.String())
	}
	for _, w := range []string{"straight from the bucket until " + ends.Local().Format("2006-01-02 15:04"), "also with nas off", "(files.example.com) sees each download and could read the file", "not counted", "cannot be ended on its own", "on nas: nfltr inbox revoke 3", "on nas: nfltr inbox send 3 --link-from machine"} {
		if !strings.Contains(said.String(), w) {
			t.Errorf("%q lacks %q", said.String(), w)
		}
	}
	if strings.Contains(said.String(), "5ec2e7") || strings.Contains(said.String(), "HTTP") {
		t.Errorf("%q", said.String())
	}
	said.Reset()
	if err := PrintLink(&out, &said, xfer.Link{Address: "http" + strings.TrimPrefix(signedExample, "https"), Item: 3}, false, "this machine", "", ""); err != nil || !strings.Contains(said.String(), "plain HTTP") || !strings.Contains(said.String(), "(nfltr inbox revoke 3") {
		t.Errorf("plain HTTP: %v, %q", err, said.String())
	}
	for what, c := range map[string]struct {
		address     string
		plain, once bool
		want        string
	}{
		"for a script":         {address: signedExample, plain: true, want: "nfltr inbox send 3 --address"},
		"for one device":       {address: signedExample, once: true, want: "another kind of link"},
		"no signature":         {address: "https://example.test/x", want: "something else"},
		"an end past 7 days":   {address: strings.Replace(signedExample, "=604800", "=604801", 1), want: "something else"},
		"words for a terminal": {address: signedExample + "\x1b[2J", want: "something else"},
		"text turned around":   {address: signedExample + "&x=\u202egnp.exe", want: "something else"},
		"a second line":        {address: signedExample + "\nhttps://example.test", want: "something else"},
		"a login in it":        {address: strings.Replace(signedExample, "https://", "https://nfltr.xyz@", 1), want: "something else"},
	} {
		var out, ev bytes.Buffer
		o := SessionOptions{Events: &Events{W: &ev, Format: FormatJSON}, stdout: &out, once: c.once, plainLink: c.plain}
		if code := sayLink(o, &xfer.Link{Address: c.address, Expires: 1, Item: 3}); code != 4 || out.Len() != 0 || !strings.Contains(ev.String(), c.want) || strings.Contains(ev.String(), "X-Amz") {
			t.Errorf("%s: exit %d, %q, %q", what, code, out.String(), ev.String())
		}
	}
}
