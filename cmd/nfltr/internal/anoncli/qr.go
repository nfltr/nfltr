// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anoncli

import (
	"io"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"rsc.io/qr"
)

// DrawQR draws text as a QR code with half blocks, two modules a character
// row, light on dark terminals too (the quiet zone is drawn light).
func DrawQR(w io.Writer, text string) error {
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return err
	}
	const quiet = 2
	dark := func(x, y int) bool { return c.Black(x, y) }
	var b strings.Builder
	for y := -quiet; y < c.Size+quiet; y += 2 {
		for x := -quiet; x < c.Size+quiet; x++ {
			top, bot := dark(x, y), dark(x, y+1)
			switch {
			case top && bot:
				b.WriteString(" ")
			case top:
				b.WriteString("▄")
			case bot:
				b.WriteString("▀")
			default:
				b.WriteString("█")
			}
		}
		b.WriteString("\n")
	}
	_, err = io.WriteString(w, b.String())
	return err
}

const sendUsage = `usage: nfltr send <file|dir>... [--qr] [--relay HOST] [--relay-only]

Share files with one device that has no account: it runs nfltr receive with
the code (or scans the QR). The code works once and expires after 10 min.
The files go straight between the devices when they can reach each other,
whatever their size (the other side then sees this machine's IP address),
else through the relay, which never reads them. The relay carries at most
5 GB of a share (it may allow less, and nfltr's allows 10 GB a day per
network): a larger share goes only directly, both sides are told so before
it starts, and it ends within a minute when the devices cannot reach each
other. --relay-only keeps a share on the relay, so there a larger one is
refused before anything is sent. When no relay
answers, the code (it begins with L) works between two devices on one
network, with no internet.

`

const receiveUsage = `usage: nfltr receive [<code|link>] [--to DIR] [--yes] [--relay HOST] [--relay-only]

Receive what nfltr send on another device shares: shows what is offered and
asks Accept; the files land in --to (default: here), never over a name that
exists. A code works once: a wrong or used one is refused. A code that begins
with L is for a device on the sender's network; it needs no internet. A phone's Plus,
Link a computer code links Plus passes instead: they are kept in nfltr's
config dir (0600), never in --to, and nfltr send spends one per share past
the free cap.

With no code it asks for one, or for a link that lasts (nfltr cp --link,
nfltr inbox send: https://ferry.nfltr.xyz/i#..., or its plain nf1... address),
and reads it from the terminal or a pipe: whoever sees such a link can
download, so it is never on the command line. A download that was cut goes on
from there with the same link. A link for one device is this one's once you
accept.

`

// SendHelpDoc is `nfltr send`'s help.
func SendHelpDoc() cliutil.CommandHelpDoc {
	return cliutil.CommandHelpDoc{
		UsageLine: "nfltr send <file|dir>... [--qr] [--relay HOST] [--relay-only]",
		Examples: []string{
			"nfltr send report.pdf               Share a file: prints a code (and a QR on a terminal)",
			"nfltr send photos/ --qr             Share a directory, the QR also in a pipe",
			"nfltr send report.pdf --relay-only  Share without a direct connection (hides this machine's IP)",
		},
		Footer: []string{"No account needed. One receiver; the code works once and expires after 10 minutes; any size directly between the devices, at most 5 GB a share through the relay.", "With no internet: the code (it begins with L) works between two devices on one Wi-Fi or network, except with --relay-only."},
	}
}

// ReceiveHelpDoc is `nfltr receive`'s help.
func ReceiveHelpDoc() cliutil.CommandHelpDoc {
	return cliutil.CommandHelpDoc{
		UsageLine: "nfltr receive [<code|link>] [--to DIR] [--yes] [--relay HOST] [--relay-only]",
		Examples: []string{
			"nfltr receive " + ExampleCode + "        Receive here, after Accept",
			"nfltr receive " + ExampleCode + " --to ~/Downloads --yes",
			"nfltr receive                       Paste a link that lasts (nfltr cp --link)",
		},
		Footer: []string{"Refuses before using the code when --to is not a directory, or without a terminal unless --yes."},
	}
}
