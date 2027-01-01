// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/send/xfer"
)

func anInbox(t *testing.T) capaddr.Address {
	t.Helper()
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	return l.Address()
}

func TestLinkIntoIsNoOtherLink(t *testing.T) {
	t.Parallel()
	a := anInbox(t)
	link, err := LinkInto(a.String())
	if err != nil {
		t.Fatal(err)
	}
	down, err := capaddr.Link(capaddr.LinkGet, a)
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]error{
		link: nil, " " + link + "\n": nil, a.String(): nil,
		down:                                 ErrDownloads,
		link[:len(link)-3]:                   capaddr.ErrLinkCut,
		strings.Replace(link, "p1", "p9", 1): capaddr.ErrLinkNewer,
		"report.pdf":                         capaddr.ErrNotLink,
	} {
		got, err := ParseLinkInto(text)
		if !errors.Is(err, want) || (err == nil) != (want == nil) || err == nil && got != a {
			t.Errorf("a text of %d bytes: %v, want %v", len(text), err, want)
		}
		if err != nil && strings.Contains(err.Error(), a.String()[20:]) {
			t.Errorf("the error quotes the secret: %v", err)
		}
	}
}

// A transfer's name is the same at each run of its sender, and nobody else can
// make it, not even for the same files at the same inbox.
func TestTransferIsItsSendersToName(t *testing.T) {
	t.Parallel()
	a, b := anInbox(t), anInbox(t)
	m := xfer.Manifest{Entries: []xfer.Entry{{Path: "a", Size: 3}}}
	other := xfer.Manifest{Entries: []xfer.Entry{{Path: "a", Size: 4}}}
	id := func(g Grant, m xfer.Manifest, run byte) [16]byte {
		tr, err := g.Transfer(m, [8]byte{run}, 2)
		if err != nil {
			t.Fatal(err)
		}
		return tr.ID
	}
	mine := Grant{Address: a, Secret: []byte("mine")}
	first := id(mine, m, 1)
	if id(mine, m, 2) != first {
		t.Error("the next run of the same sender does not go on with its transfer")
	}
	for what, x := range map[string][16]byte{
		"another sender": id(Grant{Address: a, Secret: []byte("theirs")}, m, 1),
		"another inbox":  id(Grant{Address: b, Secret: []byte("mine")}, m, 1),
		"other files":    id(mine, other, 1),
	} {
		if x == first {
			t.Errorf("%s has the same transfer", what)
		}
	}
}

func TestReceiptIsOfTheseFiles(t *testing.T) {
	t.Parallel()
	m := xfer.Manifest{Entries: []xfer.Entry{{Path: "a", Size: 3}}}
	for what, a := range map[string]xfer.Answer{
		"none":                    {OK: true},
		"no id":                   {OK: true, Receipt: &xfer.Receipt{Hash: m.Hash()}},
		"an id to break the line": {OK: true, Receipt: &xfer.Receipt{ID: "g1\x1b[2J", Hash: m.Hash()}},
		"other files":             {OK: true, Receipt: &xfer.Receipt{ID: "g1-1", Hash: "00"}},
	} {
		if _, err := CheckReceipt(a, m); err == nil {
			t.Errorf("%s: taken", what)
		}
	}
	if r, err := CheckReceipt(xfer.Answer{OK: true, Receipt: &xfer.Receipt{ID: "g1-1", Hash: m.Hash()}}, m); err != nil || r.ID != "g1-1" {
		t.Errorf("%+v %v", r, err)
	}
}

// Nothing is said of the files to what is no inbox.
func TestBeginSaysNothingToAnotherService(t *testing.T) {
	t.Parallel()
	c, s := net.Pipe()
	heard := make(chan int, 1)
	go func() {
		_, _ = io.WriteString(s, LinkHello)
		b := make([]byte, 64)
		n, _ := s.Read(b)
		heard <- n
	}()
	if err := (Grant{Address: anInbox(t)}).Begin(c, Transfer{Sessions: 1}); !errors.Is(err, ErrNotInbox) {
		t.Errorf("%v", err)
	}
	_ = c.Close()
	if n := <-heard; n != 0 {
		t.Errorf("it heard %d bytes", n)
	}
}
