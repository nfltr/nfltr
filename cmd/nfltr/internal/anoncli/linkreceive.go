// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anoncli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/send/xfer"
)

// nfltr receive with a link that lasts (openlink.go): one that a browser
// opens, https://ferry.nfltr.xyz/i#..., or its plain nf1... address.

// isLink is whether s is a link that lasts, whole or not, not a share's code
// or link.
func isLink(s string) bool {
	return len(s) > 3 && strings.EqualFold(s[:3], "nf1") || strings.HasPrefix(s, capaddr.LinkBase)
}

// pasted reads the code or link of an nfltr receive that names none, so that
// a link, a secret for days, is never on a command line.
func pasted(io *stdio) string {
	in := bufio.NewReader(io.in)
	io.in = in // what follows the line is Accept's answer
	if io.inTTY {
		fmt.Fprint(io.err, "Paste the code or the link: ")
	}
	line, _ := in.ReadString('\n')
	return strings.TrimSpace(line)
}

func receiveLinkCmd(ctx context.Context, io stdio, link, relay, to string, yes, relayOnly bool) int {
	a, err := ReadLink(link)
	if err == nil {
		err = linkReady(io, relay, to, yes)
	}
	if err != nil {
		return fail(io.err, err)
	}
	sctx, stop := context.WithCancelCause(context.WithoutCancel(ctx))
	defer context.AfterFunc(ctx, func() { stop(ErrStopped) })() // Ctrl-C keeps what came: the link lasts
	ctx = sctx
	l, err := OpenLink(ctx, LinkOptions{Address: a, RelayOnly: relayOnly, Claim: func() (string, error) {
		plain, err := capaddr.Format(a)
		if err != nil {
			return "", err
		}
		return xfer.DeviceClaim(linkDevice(), plain)
	}})
	if err != nil {
		return fail(io.err, linkRecvErr(ctx, err))
	}
	from := "The link offers "
	if l.From != "" {
		from = "The link, at the machine " + termtext.Safe(l.From) + ", offers "
	}
	fmt.Fprintf(io.out, "%s%s\n%s", from, l.Offer, l.Offer.Notes())
	if l.Once {
		fmt.Fprintln(io.out, "It is for one device: once you accept, only this one can use it.")
	}
	if !yes && !ask(io, "Accept? [y/N] ") {
		return fail(io.err, errors.New("declined; nothing was received, and the link is as good as before"))
	}
	pr := newProgress(io.err, "received", l.Offer.Bytes)
	l.OnPath, l.OnNetwork = pathLine(io.err), linkNetLine(io.err)
	res, err := l.Accept(ctx, to, pr.set)
	pr.done()
	if err != nil {
		return fail(io.err, linkRecvErr(ctx, err))
	}
	abs, _ := filepath.Abs(to)
	fmt.Fprintf(io.out, "Received %d files (%s) into %s, each verified.\n", res.Files, size(res.Bytes), abs)
	sayRenamed(io, l.Landed)
	return 0
}

// linkDevice is the file of this device's secret for links for one device.
func linkDevice() string {
	return filepath.Join(filepath.Dir(cliconfig.ConfigPath()), "link-device")
}

// linkRecvErr is err of a download by a link, with what to do next.
func linkRecvErr(ctx context.Context, err error) error {
	var kept ErrKept
	note := ""
	if errors.As(err, &kept) {
		err, note = kept.Err, "; "+kept.What()+", and the same link goes on from there"
		if over := (ErrLinkRefused{}); errors.As(err, &over) && over.Word != "" {
			note = "; " + kept.What() + ", and a new link to the same files goes on from there"
		}
	}
	var down ErrUnreachable
	var full ErrNoSpace
	var ex ErrExists
	var stopped ErrStoppedSave
	switch {
	case ctx.Err() != nil && note != "":
		return errors.New("stopped" + note)
	case ctx.Err() != nil:
		return errors.New("stopped; nothing was received, and nothing is kept")
	case errors.As(err, &stopped):
		return fmt.Errorf("not every file could be saved in %s: %w; once that is fixed, receive the same link again: nothing is sent twice", stopped.Dir, stopped.Err)
	case errors.As(err, &full):
		return fmt.Errorf("not enough space on this device (the files are %s%s): free some space, then receive the same link again%s", size(full.Need), freeNote(full.Free), note)
	case errors.As(err, &ex):
		return fmt.Errorf("%s already exists in %s; nothing was received: move it away or pick another directory (--to DIR), then receive the same link again", ex.Name, ex.Dir)
	case errors.Is(err, ErrNotOffered):
		return errors.New("the machine serves something else at this link now; nothing was kept: open the link again to see what")
	case errors.As(err, &down), pathBroke(err):
		return fmt.Errorf("no connection to the link's relay (%v): check this machine's network, then receive the same link again%s", err, note)
	}
	return fmt.Errorf("%w%s", err, note)
}

// linkReady is why a link cannot be received here, before anything is asked
// of it (nil: it can).
func linkReady(io stdio, relay, to string, yes bool) error {
	switch fi, err := os.Stat(to); {
	case relay != "":
		return errors.New("a link names its relay: leave --relay out")
	case err != nil || !fi.IsDir():
		return fmt.Errorf("--to %s is not a directory: make it (mkdir -p %s) and run nfltr receive again", to, to)
	case !yes && !io.inTTY:
		return errors.New("no terminal to ask Accept on: run it on a terminal, or add --yes to accept what the link offers")
	}
	return nil
}
