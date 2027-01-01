// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// An inbox from before codes ends the session in place of its word on them,
// as one from before links does (TestLinkHello).
func TestCodeHello(t *testing.T) {
	t.Parallel()
	if err := codeHello(strings.NewReader(push.CodeHello+"more"), false); err != nil {
		t.Fatalf("ours: %v", err)
	}
	old := codeHello(strings.NewReader(""), false)
	if old != errNoCodes { //nolint:errorlint // the value itself
		t.Fatalf("an older inbox: %v", old)
	}
	for _, w := range []string{"too old to make a code", "nothing was sent", "nfltr update", "without --code"} {
		if !strings.Contains(old.Error(), w) {
			t.Errorf("%q lacks %q", old, w)
		}
	}
	if err := codeHello(strings.NewReader(""), true); err != io.EOF { //nolint:errorlint // the value itself
		t.Fatalf("a later session that ends: %v", err)
	}
	if err := codeHello(strings.NewReader(push.LinkHello+strings.Repeat("x", 9)), false); err != errRecvVersion { //nolint:errorlint // the value itself
		t.Fatalf("the word on links: %v", err)
	}
}

// cp --code prints the code and its link alone on stdout. The files landed
// and no code came: exit 4, nothing on stdout, and the event says both and
// what to run on the other machine. No event ever holds the code.
func TestSayCode(t *testing.T) {
	t.Parallel()
	const code = "20103-memory-toast-beyond"
	until := time.Now().Add(10 * time.Minute).Unix()
	for name, c := range map[string]struct {
		link *xfer.Link
		code int
		want []string
	}{
		"a code":         {&xfer.Link{Code: code, Expires: until, Item: 3}, 0, nil},
		"why not":        {&xfer.Link{Item: 3, Error: "the relay has no room"}, 4, []string{"the files arrived", "the relay has no room", "nfltr inbox send 3 --code"}},
		"none":           {nil, 4, []string{"the files arrived", "sent none", "--code"}},
		"something else": {&xfer.Link{Code: "\x1b]0;example.test\a", Expires: until, Item: 3}, 4, []string{"the files arrived", "sent something else"}},
	} {
		var out, ev bytes.Buffer
		o := SessionOptions{Events: &Events{W: &ev, Format: FormatJSON}, stdout: &out}
		got := sayCode(o, c.link)
		if want := code + "\nhttps://ferry.nfltr.xyz/s#" + code + "\n"; got != c.code || c.code == 0 && out.String() != want || c.code != 0 && out.Len() > 0 {
			t.Errorf("%s: exit %d, %q on stdout, want %d", name, got, out.String(), c.code)
		}
		for _, w := range c.want {
			if !strings.Contains(ev.String(), w) {
				t.Errorf("%s: event %q lacks %q", name, ev.String(), w)
			}
		}
		if strings.Contains(ev.String(), "toast") || strings.Contains(ev.String(), "example.test") {
			t.Errorf("%s: an event holds what the other machine sent as the code", name)
		}
	}
}

// What cannot have a code is refused before anything connects: more than a
// share without an account gives, and a link as well.
func TestCpCodeRefusedHere(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if got := cpCmd([]string{"report.pdf", "nas/inbox", "--link", "--code"}, nil, &out); got != ExitCodes[nfnet.CodeUsage.String()] || out.Len() > 0 {
		t.Errorf("a link and a code: exit %d, %q", got, out.String())
	}
	p := filepath.Join(t.TempDir(), "disk.img")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for n, refused := range map[int64]bool{anoncli.MaxShare: false, anoncli.MaxShare + 1: true} {
		if err := f.Truncate(n); err != nil {
			t.Fatal(err)
		}
		src, err := xfer.NewSource([]string{p})
		if err != nil {
			t.Fatal(err)
		}
		if err := codeTooBig(src); (err != nil) != refused || refused && !(strings.Contains(err.Error(), "without an account") && strings.Contains(err.Error(), "nothing was sent")) {
			t.Errorf("%d bytes: %v", n, err)
		}
	}
}
