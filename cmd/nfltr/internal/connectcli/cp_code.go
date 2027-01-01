// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
	"golang.org/x/term"
)

// cp --code: the receiving machine shares what
// it got, and its answer carries the share's code.

// errNoCodes is a serve --recv service from before codes: it ended the
// session on the Transfer that asks for one. No file byte has gone.
var errNoCodes = &nfnet.Error{Code: nfnet.CodeRefused, Message: "the other machine's nfltr is too old to make a code, and nothing was sent: update it there (nfltr update), or send without --code"}

// codeTooBig refuses, before cp connects, what no code can give.
func codeTooBig(src *xfer.Source) error {
	if _, n := src.Files(); n > anoncli.MaxShare {
		return fmt.Errorf("a code gives at most %s (the limit of a share without an account), and this is %s: nothing was sent. Send it in parts, or without --code", anonshare.Size(anoncli.MaxShare), anonshare.Size(anonshare.Over(n, anoncli.MaxShare)))
	}
	return nil
}

// codeHello is linkHello for a code.
func codeHello(r io.Reader, again bool) error {
	return wordOn(r, push.CodeHello, errNoCodes, again)
}

// sayCode ends a cp --code whose files landed, as sayLink a cp --link.
func sayCode(o SessionOptions, l *xfer.Link) int {
	machine, _, _ := strings.Cut(o.target(), "/")
	fail := func(why string) int {
		item := "<item>"
		if l != nil && l.Item > 0 {
			item = fmt.Sprint(l.Item)
		}
		o.Events.Emit(Event{Event: "error", Target: o.target(), Code: nfnet.CodeRefused.String(), Reason: reasonNoCode,
			Message: fmt.Sprintf("the files arrived, but there is no code for them: %s; to try again, run there: nfltr inbox send %s --code", why, item)})
		return ExitCodes[nfnet.CodeRefused.String()]
	}
	switch {
	case l == nil:
		return fail("the other machine sent none")
	case l.Error != "":
		return fail(l.Error)
	}
	if err := PrintCode(o.stdout, os.Stderr, *l, machine, fmt.Sprintf("on %s with: nfltr inbox revoke %d", machine, l.Item)); err != nil {
		return fail(err.Error())
	}
	return 0
}

// PrintCode prints l's code and the same code as a link, a line each, on
// stdout, and on stderr what a person needs to know of them, with the link's
// QR on a terminal. where shares; end is the command that ends it.
func PrintCode(stdout, stderr io.Writer, l xfer.Link, where, end string) error {
	number, words, err := anonshare.ParseCode(l.Code)
	if err != nil {
		return errors.New("the other machine sent something else")
	}
	code := number + "-" + string(words)
	link := anonshare.ShareLink(code)
	if f, ok := stderr.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		_ = anoncli.DrawQR(stderr, link)
	}
	fmt.Fprintln(stdout, code)
	fmt.Fprintln(stdout, link)
	fmt.Fprintf(stderr, "Above are a code and the same code as a link, for one device until %s. The files come from %s: keep it on until the download ended.\n", time.Unix(l.Expires, 0).Local().Format("15:04"), where)
	fmt.Fprintf(stderr, "On a phone: type the code in Ferryit, or open the link. On a computer: open the link, or run nfltr receive with the code. No account is needed.\n")
	fmt.Fprintf(stderr, "The first device that uses it gets the files, and a wrong try ends it. End it sooner %s\n", end)
	return nil
}

// reasonNoCode is the error event's reason when the files of a cp --code
// landed and no code came back.
const reasonNoCode = "no_code"
