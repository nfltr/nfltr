// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

// Package anoncli is `nfltr send` and `nfltr receive`: the anonymous share
// between two devices that share no organisation (relay-core's
// anonymous share design, core/anonshare). The sender opens a session at
// the relay's /s mailbox and shows a code (and, on a terminal or with --qr,
// a QR of the share link); one receiver claims it, both run CPace and key
// confirmation (core/anonshare), the receiver accepts the offer, and the
// bytes go as nfltr-send's verified transfer (github.com/nfltr/nfltr/send/xfer)
// inside the session's AEAD records. No account, no key on disk.
package anoncli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/share"
	"github.com/nfltr/nfltr/send/share/lan"
	"github.com/nfltr/nfltr/send/xfer"
	"golang.org/x/term"
)

// io is the command's terminal: stdin for the Accept question, and whether
// stdin and stdout are terminals.
type stdio struct {
	in             io.Reader
	out, err       io.Writer
	inTTY, outTTY  bool
	interruptAfter func(context.Context) (context.Context, context.CancelFunc)
	showLink       bool // showLink's (a test shows it either way)
}

func osStdio() stdio {
	return stdio{
		in: os.Stdin, out: os.Stdout, err: os.Stderr,
		inTTY: term.IsTerminal(int(os.Stdin.Fd())), outTTY: term.IsTerminal(int(os.Stdout.Fd())), showLink: showLink,
		interruptAfter: func(ctx context.Context) (context.Context, context.CancelFunc) {
			// The first Ctrl-C cancels the share (it ends within
			// cancelWait); the signals' default is back before the
			// cancel, so a second Ctrl-C ends the process at once.
			ctx, cancel := context.WithCancel(ctx)
			sig := make(chan os.Signal, 1)
			signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
			go func() {
				select {
				case <-sig:
				case <-ctx.Done():
				}
				signal.Stop(sig)
				cancel()
			}()
			return ctx, func() { signal.Stop(sig); cancel() }
		},
	}
}

// SendCmd is `nfltr send`.
func SendCmd(args []string) int {
	verbose()
	LocalNetworkByDefault()
	return withPin(func() int { return sendCmd(args, osStdio()) })
}

// ReceiveCmd is `nfltr receive`.
func ReceiveCmd(args []string) int {
	verbose()
	LocalNetworkByDefault()
	return withPin(func() int { return receiveCmd(args, osStdio()) })
}

// verbose: VERBOSE=1 (the tcp and http commands' switch too) prints the
// share's debug lines on stderr (SetDebugLog: network, relay connection and
// path events, and how a direct channel ended); a line names addresses.
func verbose() {
	if cliutil.EnvOrBool("VERBOSE", false) {
		SetDebugLog(func(l string) { fmt.Fprintln(os.Stderr, "nfltr: debug: "+l) })
	}
}

// withPin honours NFLTR_RELAY_CERT_SHA256 (a lab or self-hosted relay's
// self-signed certificate); a machine's saved pin is its organisation's
// relay, not the share relay, so it is not read.
func withPin(run func() int) int {
	if err := PinRelay(os.Getenv(relaytrust.PinEnv)); err != nil {
		return fail(os.Stderr, fmt.Errorf("%s: %v; fix or unset it", relaytrust.PinEnv, err))
	}
	return run()
}

func fail(w io.Writer, err error) int {
	fmt.Fprintln(w, "nfltr:", termtext.Long(err.Error()))
	return 1
}

func sendCmd(args []string, io stdio) int {
	fs := flag.NewFlagSet("nfltr send", flag.ContinueOnError)
	fs.SetOutput(io.err)
	relay := fs.String("relay", "", "the relay `host` whose share mailbox carries the session (default: one from the signed relay list; a relay on no list makes a code ending in 99, received with --relay)")
	qr := fs.Bool("qr", false, "draw the QR of the share link also when stdout is not a terminal")
	relayOnly := fs.Bool("relay-only", false, relayOnlyUsage)
	fs.Usage = func() { fmt.Fprint(io.err, sendUsage); fs.PrintDefaults() }
	if err := cliutil.ParseFlags(fs, cliutil.ReorderArgs(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(io.err, "nfltr send: name what to send: nfltr send <file|dir>...")
		return 2
	}
	again := "nfltr send " + strings.Join(fs.Args(), " ")
	if *relay != "" {
		again += " --relay " + *relay
	}
	if *relayOnly {
		again += " --relay-only"
	}
	ctx, stop := io.interruptAfter(context.Background())
	defer stop()
	ctx = WithLinkedPasses(ctx, envOf(ctx).passes())
	for {
		code, spent := sendOnce(ctx, io, *relay, fs.Args(), *qr || io.outTTY, *relayOnly, again)
		// A code that was used, declined or abandoned is spent: offer a new
		// one (a terminal), or name the command that makes one.
		if !spent {
			return code
		}
		if !io.inTTY || !io.outTTY {
			fmt.Fprintf(io.err, "nfltr: this code is spent; for a new code: %s\n", again)
			return code
		}
		if !ask(io, "This code is spent. Share again with a new code? [y/N] ") {
			fmt.Fprintf(io.out, "Not shared again. For a new code later: %s\n", again)
			return code
		}
	}
}

// sendOnce is one share with one code (a new one when its relay was lost
// before a receiver joined); spent is true when it ended without success
// after the code was shown (and the user did not cancel).
func sendOnce(ctx context.Context, io stdio, relay string, paths []string, drawLink, relayOnly bool, again string) (code int, spent bool) {
	ctx = WithRelayOnly(ctx, relayOnly)
	sh, err := Share(ctx, relay, paths) // ErrPaused before the code when relayOnly and the relay carries no files
	if err != nil {
		passLost(ctx, io, err)
		return shareFail(ctx, io, err, again), false
	}
	sh.OnPath, sh.OnNetwork = sh.Offer.pathLine(io.err), netLine(io.err)
	if sh.Local {
		sh.OnPath = localPathLine(io.err)
	}
	var pr *progress
	connected := func() {
		fmt.Fprintln(io.out, "The receiver is connected; waiting for them to accept...")
		pr = newProgress(io.err, "sent", sh.Offer.Bytes)
	}
	showCode(io, sh, relay, drawLink)
	a, err := sh.Run(ctx, connected, func(n int64) { pr.add(n) })
	for lostRelay := (ErrRelayLost{}); errors.As(err, &lostRelay) && ctx.Err() == nil; {
		n, rerr := sh.Reissue(ctx)
		if rerr != nil {
			fmt.Fprintf(io.err, "nfltr: %v; the code %s no longer works.\n", lostRelay, sh.Code)
			passLost(ctx, io, rerr)
			return shareFail(ctx, io, rerr, again), false
		}
		where := ""
		if n.relay != sh.relay {
			where = "on another relay "
		}
		fmt.Fprintf(io.out, "%v; the code %s no longer works; a new code %sfollows.\n", lostRelay, sh.Code, where)
		sh = n
		showCode(io, sh, relay, drawLink)
		a, err = sh.Run(ctx, connected, func(n int64) { pr.add(n) })
	}
	if pr != nil {
		pr.done()
	}
	if errors.As(err, new(ErrRelayLost)) { // cancelled before a Reissue
		passLost(ctx, io, sh.Close())
	}
	passLost(ctx, io, err)
	untold := func(s string) error { return errors.New(s) }
	if sh.Local {
		err, untold = localEnd(err), func(s string) error { return localUntold(errors.New(s)) }
	}
	var ref ErrRefused
	var lost ErrConnLost
	var direct ErrDirectOnly
	switch {
	case err == nil:
	case pr == nil && !sh.Local && ctx.Err() != nil && errors.Is(err, ErrUntold):
		return fail(io.err, errors.New("cancelled; nothing was sent; the relay did not answer, so the code may still be open there until it expires; run nfltr send again to share")), false
	case pr == nil && ctx.Err() != nil:
		return fail(io.err, errors.New("cancelled; nothing was sent and the code no longer works")), false
	case ctx.Err() != nil && errors.Is(err, ErrUntold):
		return fail(io.err, untold("cancelled; the relay did not answer, so the receiver may not have been told; run nfltr send again to share")), false
	case ctx.Err() != nil:
		return fail(io.err, errors.New("cancelled; the receiver was told; run nfltr send again to share")), false
	case errors.As(err, &direct) && direct.Lost:
		return fail(io.err, fmt.Errorf("%v: %s; the same files shared again continue from what the receiver verified: %s", direct, direct.Next(plusCap(ctx)), again)), true
	case errors.As(err, &direct):
		return fail(io.err, fmt.Errorf("%v; nothing was sent: %s, then run %s", direct, direct.Next(plusCap(ctx)), again)), true
	case errors.Is(err, anonshare.ErrDeclined):
		return fail(io.err, errors.New(anonshare.ErrDeclined.Error()+"; to send again: "+again)), true
	case errors.As(err, &ref) && ref.NoSpace():
		return fail(io.err, errors.New("the receiver ran out of space ("+ref.Message+"); nothing was sent: ask them to free space, then run nfltr send again")), true
	case errors.As(err, &ref) && ref.PartSaved():
		return fail(io.err, fmt.Errorf("every file arrived, but the receiver could not save them all (%s); once that is fixed there, share the same files again: the rest is saved then, and nothing is sent again: %s", ref.Message, again)), true
	case errors.As(err, &ref):
		return fail(io.err, fmt.Errorf("%v; nothing was sent", ref)), true
	case errors.Is(err, ErrUnconfirmed):
		return fail(io.err, fmt.Errorf("%v; ask them what arrived", err)), true
	case errors.Is(err, anonshare.ErrIncomplete):
		return fail(io.err, errors.New("the receiver did not confirm the end, so the share is not complete; ask them what arrived")), true
	case errors.As(err, new(ErrNetworkDead)):
		return fail(io.err, sendDead(again)), true
	case errors.Is(err, ErrRelayGone):
		return fail(io.err, ErrRelayGone), true
	case errors.Is(err, ErrLocalLost):
		return fail(io.err, fmt.Errorf("%v: share the same files again and the receiver continues from what it verified", err)), true
	case errors.As(err, &lost):
		return fail(io.err, fmt.Errorf("%v; the share stopped: share the same files again and the receiver continues from what it verified", lost)), true
	case errors.Is(err, anonshare.ErrPauseOver):
		return fail(io.err, fmt.Errorf("%v: run %s, and the receiver continues from what it verified", err, again)), true
	case errors.Is(err, anonshare.ErrPaused): // the relay carries signalling only and no direct path formed; no other relay is tried
		return fail(io.err, fmt.Errorf("%v; nothing was sent: run %s with the receiver on the same network (neither side --relay-only), or link Plus passes from the phone (Plus, Link a computer) first", err, pausedAgain(again))), false
	case errors.Is(err, anonshare.ErrUpdate): // the receiver's app is newer: this build's wire is too old for it
		return fail(io.err, fmt.Errorf("%v; the code no longer works: run nfltr update, then run %s", err, again)), true
	case pr == nil || errors.Is(err, ErrReceiverGone) || errors.Is(err, anonshare.ErrCancelled) || errors.Is(err, anonshare.ErrPeerSuspended) || errors.Is(err, anonshare.ErrExpired) || errors.Is(err, anonshare.ErrBudget) || errors.Is(err, anonshare.ErrVersion):
		return fail(io.err, err), true
	default:
		return fail(io.err, fmt.Errorf("%v; the share is closed", err)), true
	}
	fmt.Fprintf(io.out, "Sent %d files (%s); they arrived intact, confirmed by the receiver. To share more: nfltr send <file|dir>\n", a.Files, size(a.Bytes))
	return 0, false
}

// passLost says that the pass of a share nobody joined could not be kept
// (err is ErrPassNotKept); how the share ended is said after it.
func passLost(ctx context.Context, io stdio, err error) {
	var lost ErrPassNotKept
	if errors.As(err, &lost) {
		fmt.Fprintf(io.err, "nfltr: this share's Plus pass could not be written back to %s (%v), so this computer has one less: fix that (free some space, or the file), then link this computer again from the phone (Plus, Link a computer)\n", envOf(ctx).passes(), lost.Why)
	}
}

// pausedAgain is again without --relay-only: while the free relay is
// paused (anonshare.ErrPaused) a share without Plus goes direct or not at
// all.
func pausedAgain(again string) string { return strings.Replace(again, " --relay-only", "", 1) }

// shareFail words a share that did not open (nothing was shared).
func shareFail(ctx context.Context, io stdio, err error, again string) int {
	var big ErrTooBig
	var bad ErrPath
	var none ErrNoRelay
	var down ErrUnreachable
	var notRelay ErrNotShareRelay
	var full ErrAddressRefused
	var unserved ErrNotServed
	switch {
	case errors.Is(err, anonshare.ErrUpdate): // the relay list or the relay retired this build's wire
		return fail(io.err, fmt.Errorf("%v; nothing was shared: run nfltr update, then run %s", err, again))
	case errors.As(err, &big):
		return fail(io.err, fmt.Errorf("%v; nothing was shared: run %s, which goes directly between the two devices whatever the size, or send it in parts of at most %s", big, pausedAgain(again), anonshare.Size(big.Max)))
	case errors.As(err, &bad):
		return fail(io.err, fmt.Errorf("%v; nothing was shared: fix the path and run nfltr send again", err))
	case ctx.Err() != nil:
		return fail(io.err, errors.New("cancelled; nothing was shared"))
	case errors.Is(err, anonshare.ErrHeld): // notice 20 with its text: every relay asks the same issuer; the pass is kept
		return fail(io.err, fmt.Errorf("%v; nothing was shared: run %s again in two minutes", err, again))
	case errors.Is(err, anonshare.ErrPass): // the relay's word alone: its own text is not repeated
		return fail(io.err, fmt.Errorf("the relay refused this share's Plus pass; nothing was shared and the pass was kept: run %s to try again", again))
	case errors.Is(err, anonshare.ErrPaused): // notice 21: no other relay is tried (paused fleet-wide)
		return fail(io.err, fmt.Errorf("%v; nothing was shared: run %s with the receiver on the same network, or link Plus passes from the phone (Plus, Link a computer) first", err, pausedAgain(again)))
	case errors.Is(err, lan.ErrRefused):
		return fail(io.err, fmt.Errorf("no share relay answered, and %v; nothing was shared: after that run %s", err, again))
	case errors.As(err, &none) && errors.Is(err, anonshare.ErrNotHere):
		return fail(io.err, fmt.Errorf("%v; nothing was shared: run %s later, or name a relay that carries it with --relay", none, again))
	case errors.As(err, &none) && errors.Is(err, anonshare.ErrBusy):
		return fail(io.err, fmt.Errorf("%v; nothing was shared: try again in a minute: run %s", none, again))
	case errors.As(err, &none) && errors.Is(err, anonshare.ErrBudget):
		return fail(io.err, fmt.Errorf("%v; nothing was shared: run %s after that wait", none, again))
	case errors.As(err, &none):
		return fail(io.err, fmt.Errorf("%v; nothing was shared: check the network, then run %s", none, again))
	case errors.Is(err, anonshare.ErrNotHere): // the relay named with --relay
		return fail(io.err, fmt.Errorf("%v; nothing was shared: run nfltr send without --relay to use the next listed share relay", err))
	case errors.Is(err, anonshare.ErrBusy): // the relay named with --relay
		return fail(io.err, fmt.Errorf("%v; nothing was shared: run %s again in a minute, or without --relay to use another share relay", err, again))
	case errors.As(err, &down):
		return fail(io.err, fmt.Errorf("%v; nothing was shared: check the network (or --relay), then run %s", down, again))
	case errors.As(err, &notRelay):
		return fail(io.err, fmt.Errorf("%v; nothing was shared: name an nfltr relay with --relay, then run nfltr send again", notRelay))
	case errors.As(err, &full): // a new code now is refused the same way
		return fail(io.err, fmt.Errorf("%v; nothing was shared and no code was made: wait until another share from this network ends, or a few minutes, then run %s", full, again))
	case errors.As(err, &unserved):
		return fail(io.err, fmt.Errorf("%v; nothing was shared and no code was made: check the network (or --relay), then run %s", unserved, again))
	}
	return fail(io.err, err)
}

// showLink: nfltr send prints the share's link (https://ferry.nfltr.xyz/s#
// and the code): that receive page is published (TestSendLink; false hides
// the link). The QR, whose payload is the link the Ferryit app scans, and
// the code are shown either way.
const showLink = true

// showCode prints sh's code, its link (and QR) and the receiver's command.
func showCode(io stdio, sh *Outgoing, relay string, drawLink bool) {
	if sh.Fallback != "" {
		fmt.Fprintf(io.err, "nfltr: %s\n", sh.Fallback)
	}
	fmt.Fprintf(io.out, "Sharing %s\n", sh.Offer)
	if !sh.Local {
		fmt.Fprint(io.out, sh.Offer.directLine())
	}
	switch {
	case drawLink:
		if err := DrawQR(io.out, sh.Link); err != nil {
			fmt.Fprintln(io.err, "nfltr: the QR does not fit:", termtext.Long(err.Error()))
		}
		if io.showLink && !sh.Local { // with no internet nothing opens it
			fmt.Fprintf(io.out, "Scan the QR or open %s\n", sh.Link)
		} else {
			fmt.Fprintln(io.out, "Scan the QR with the Ferryit app")
		}
	case io.showLink && !sh.Local:
		fmt.Fprintf(io.out, "Link (the same code): open %s\n", sh.Link)
	}
	fmt.Fprintf(io.out, "Code: %s\n", sh.Code)
	if sh.Local {
		fmt.Fprintln(io.out, "No share relay answered, so this code works only on this network: the other device joins the same Wi-Fi or network first")
	}
	recv := "nfltr receive " + sh.Code
	if relay != "" {
		recv = "nfltr receive --relay " + relay + " " + sh.Code
	}
	fmt.Fprintf(io.out, "On the other device: %s (one receiver; the code expires at %s)\n", recv, sh.Expires.Local().Format("15:04"))
}
func receiveCmd(args []string, io stdio) int {
	fs := flag.NewFlagSet("nfltr receive", flag.ContinueOnError)
	fs.SetOutput(io.err)
	relay := fs.String("relay", "", "claim at this relay `host`; a listed relay claims a code of another listed relay through itself (it carries the share there; a relay that does not: claimed at the code's relay). A code ending in 99 (the sender's relay on no list) needs it. Default: the relay the code names in the signed relay list")
	to := fs.String("to", ".", "the `directory` the files land in")
	yes := fs.Bool("yes", false, "accept the offer without asking (needed without a terminal)")
	relayOnly := fs.Bool("relay-only", false, relayOnlyUsage)
	fs.Usage = func() { fmt.Fprint(io.err, receiveUsage); fs.PrintDefaults() }
	if err := cliutil.ParseFlags(fs, cliutil.ReorderArgs(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	named := fs.Arg(0)
	if fs.NArg() == 0 {
		named = pasted(&io)
	}
	if fs.NArg() > 1 || named == "" {
		fmt.Fprintln(io.err, "nfltr receive: name the code or link the sender shows: nfltr receive <code|link>")
		return 2
	}
	if fs.NArg() == 1 && isLink(named) {
		return fail(io.err, errors.New("whoever sees this link can download, and a command line is visible to every user of this machine: run nfltr receive with nothing after it, then paste the link"))
	}
	// Every refusal that needs no relay comes before the claim: a claim
	// burns the code.
	ctx, stop := io.interruptAfter(context.Background())
	defer stop()
	if isLink(named) {
		return receiveLinkCmd(ctx, io, named, *relay, *to, *yes, *relayOnly)
	}
	tg, err := envOf(ctx).parseTarget(*relay, named)
	if err != nil {
		return fail(io.err, err)
	}
	tg.RelayOnly = *relayOnly
	if fi, err := os.Stat(*to); err != nil || !fi.IsDir() {
		return fail(io.err, fmt.Errorf("--to %s is not a directory; the code is still unused: make it (mkdir -p %s) and run nfltr receive again", *to, *to))
	}
	if !*yes && !io.inTTY {
		return fail(io.err, errors.New("no terminal to ask Accept on; the code is still unused: run it on a terminal, or add --yes to accept what the sender offers"))
	}
	recvErr := recvErr
	if tg.Local() {
		recvErr = localRecvErr
	}
	in, err := (&Claiming{OnNetwork: netLine(io.err)}).Claim(ctx, tg)
	if err != nil {
		return fail(io.err, recvErr(ctx, err, false))
	}
	if in.Note != "" {
		fmt.Fprintln(io.err, termtext.Long(in.Note))
	}
	if in.Offer.IsPassLink() {
		return linkCmd(ctx, io, in, *yes)
	}
	fmt.Fprintf(io.out, "The sender offers %s\n%s", in.Offer, in.Offer.Notes())
	if !*yes {
		yes, answered := askWhile(io, "Accept? [y/N] ", in.Gone())
		if !answered { // the sender left or cancelled, or Ctrl-C, while asking
			in.Close()
			return fail(io.err, recvErr(ctx, untoldIf(in.untold && ctx.Err() != nil, in.Err()), true))
		}
		if !yes {
			in.Decline(ctx)
			return fail(io.err, errors.New("declined; nothing was received and the sender was told"))
		}
	}
	pr := newProgress(io.err, "received", in.Offer.Bytes)
	in.OnPath, in.OnNetwork = in.Offer.pathLine(io.err), netLine(io.err)
	if tg.Local() {
		in.OnPath = localPathLine(io.err)
	}
	a, err := in.Accept(ctx, *to, pr.set)
	pr.done()
	var ex ErrExists
	var ref ErrRefused
	var full ErrNoSpace
	var stopped ErrStoppedSave
	switch {
	case errors.As(err, &stopped):
		return fail(io.err, fmt.Errorf("not every file could be saved in %s: %w; %s", *to, stopped, stopped.Next()))
	case errors.As(err, &full):
		return fail(io.err, fmt.Errorf("not enough space on this device (the share is %s%s); nothing was kept and the sender was told: free some space, then ask the sender to share again", size(in.Offer.Bytes), freeNote(full.Free)))
	case errors.As(err, &ex):
		return fail(io.err, fmt.Errorf("%s already exists in %s; nothing was received and the sender was told: move it away or pick another directory (--to DIR), then ask the sender to share again", ex.Name, *to))
	case errors.As(err, &ref):
		return fail(io.err, fmt.Errorf("%s; ask the sender to share again", ref.Message))
	case err != nil:
		return fail(io.err, recvErr(ctx, err, true))
	}
	abs, _ := filepath.Abs(*to)
	fmt.Fprintf(io.out, "Received %d files (%s) into %s, each verified.\n", a.Files, size(a.Bytes), abs)
	sayRenamed(io, in.Landed)
	return 0
}

// sayRenamed names what the disk could not hold under its own name.
func sayRenamed(io stdio, l Landed) {
	if s := xfer.RenamedLine(l.Renamed); s != "" {
		fmt.Fprintln(io.out, s)
	}
}

// localRecvErr is recvErr of a local share.
func localRecvErr(ctx context.Context, err error, paired bool) error {
	switch {
	case ctx.Err() != nil:
	case errors.Is(err, ErrHidden):
		return errors.New("a share on the local network shows each device's address to the other, so --relay-only cannot carry it; the code is still unused: run nfltr receive again without --relay-only")
	case errors.Is(err, lan.ErrNoNetwork), errors.Is(err, lan.ErrElsewhere), errors.Is(err, lan.ErrNotFound), errors.Is(err, lan.ErrRefused):
		return fmt.Errorf("%v; the code is still unused: run nfltr receive again after that", err)
	}
	return localUntold(recvErr(ctx, localEnd(err), paired))
}

// recvErr words a receive that failed; paired is whether it got past the
// handshake. Past the claim, what was verified is kept only as ErrKept
// says (else Accept removed its partial stage).
func recvErr(ctx context.Context, err error, paired bool) error {
	var kept ErrKept
	if errors.As(err, &kept) && ctx.Err() == nil {
		said := recvErr(ctx, kept.Err, paired).Error()
		if strings.Contains(said, "nothing was kept") {
			return errors.New(strings.Replace(said, "nothing was kept", kept.Note(), 1))
		}
		return fmt.Errorf("%s; %s", said, kept.Note())
	}
	var down ErrUnreachable
	var notRelay ErrNotShareRelay
	var lost ErrConnLost
	var unknown ErrUnknownRelay
	var configured ErrConfiguredRelay
	var direct ErrDirectOnly
	switch {
	case errors.As(err, &direct) && direct.Hidden:
		return fmt.Errorf("%v; nothing was received and the sender was told: ask them to share again, then run nfltr receive without --relay-only", direct)
	case errors.As(err, &direct):
		return fmt.Errorf("%v; nothing was kept: %s, then ask the sender to share again", direct, direct.Next(plusCap(ctx)))
	case errors.As(err, &configured):
		return configured // its text names the next step
	case errors.As(err, &unknown):
		return fmt.Errorf("%v; the code is still unused: run nfltr update, then nfltr receive again", unknown)
	case !paired && errors.Is(err, anonshare.ErrUpdate): // refused before the claim (spec WireVersion.tla)
		return fmt.Errorf("%v; the code is still unused: run nfltr update, then nfltr receive again", err)
	case ctx.Err() != nil && errors.Is(err, ErrUntold):
		return errors.New("cancelled; nothing was kept; the relay did not answer, so the sender may not have been told; ask them to share again")
	case ctx.Err() != nil && paired:
		return errors.New("cancelled; nothing was kept and the sender was told; ask them to share again")
	case ctx.Err() != nil && errors.Is(err, context.Canceled):
		return errors.New("cancelled; nothing was received; ask the sender to share again")
	case errors.As(err, &down):
		return fmt.Errorf("%v; check the network (or --relay), then run nfltr receive again; if the relay stays unreachable, ask the sender for a new code", down)
	case errors.As(err, &notRelay):
		return fmt.Errorf("%v; name the sender's relay with --relay, then run nfltr receive again", notRelay)
	case errors.As(err, new(ErrNetworkDead)):
		return errors.New("no connection: nothing was acknowledged until the share gave up; nothing was kept: check this machine's network, then ask the sender for a new code")
	case errors.Is(err, ErrRelayGone):
		return ErrRelayGone
	case errors.As(err, &lost):
		return fmt.Errorf("%v; nothing was kept: ask the sender for a new code", lost)
	case errors.Is(err, ErrSenderGone), errors.Is(err, anonshare.ErrPauseOver):
		return fmt.Errorf("%v; nothing was kept: ask the sender to share again", err)
	case errors.Is(err, anonshare.ErrPaused): // the relay carries signalling only and no direct path formed
		return fmt.Errorf("%v; nothing was kept: put both devices on the same network (neither side --relay-only), then ask the sender to share again", err)
	case !paired:
		return err
	}
	for _, k := range []error{anonshare.ErrCancelled, anonshare.ErrPeerSuspended, anonshare.ErrExpired, anonshare.ErrBudget, anonshare.ErrRecord, anonshare.ErrUsedOrWrong, anonshare.ErrIncomplete, ErrNotOffered} {
		if errors.Is(err, k) {
			return err // its text names the next step
		}
	}
	return fmt.Errorf("%v; nothing was kept: ask the sender to share again", err)
}

func ask(io stdio, q string) bool {
	fmt.Fprint(io.out, q)
	line, _ := bufio.NewReader(io.in).ReadString('\n')
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes"
}

// askWhile is ask, unless gone closes first (answered false).
func askWhile(io stdio, q string, gone <-chan struct{}) (yes, answered bool) {
	ch := make(chan bool, 1)
	go func() { ch <- ask(io, q) }()
	select {
	case y := <-ch:
		return y, true
	case <-gone:
		fmt.Fprintln(io.out)
		return false, false
	}
}

// progress prints "<verb> n of total" on w at most twice a second.
type progress struct {
	mu    sync.Mutex
	w     io.Writer
	verb  string
	total int64
	n     int64
	last  time.Time
	shown bool
}

func newProgress(w io.Writer, verb string, total int64) *progress {
	return &progress{w: w, verb: verb, total: total}
}

func (p *progress) add(n int64) { p.mu.Lock(); p.n += n; p.show(false); p.mu.Unlock() }
func (p *progress) set(n int64) { p.mu.Lock(); p.n = n; p.show(false); p.mu.Unlock() }
func (p *progress) done()       { p.mu.Lock(); p.show(true); p.mu.Unlock() }

func (p *progress) show(final bool) {
	if !final && time.Since(p.last) < 500*time.Millisecond || final && !p.shown && p.n == 0 {
		return
	}
	p.last, p.shown = time.Now(), true
	end := "\r"
	if final {
		end = "\n"
	}
	fmt.Fprintf(p.w, "%s %s of %s%s", p.verb, size(p.n), size(p.total), end)
}

const relayOnlyUsage = "keep the share on the relay: no direct connection, so the other side never sees this machine's IP address"

// pathLine prints the share's path when it changes, with what it means
// for the user.
func pathLine(w io.Writer) PathFunc {
	return func(_ bool, reason string) {
		switch reason {
		case ReasonDirectLAN:
			fmt.Fprintln(w, "\nDirect connection over the local network; the relay no longer carries the files.")
		case ReasonDirectInternet:
			fmt.Fprintln(w, "\nDirect connection: the other side can see this machine's IP address (--relay-only hides it next time).")
		case ReasonPunched:
			fmt.Fprintln(w, "\nLikely a direct connection, at an address the relay named: this machine cannot rule out that the relay still carries the files (encrypted end to end either way). The other side can see this machine's IP address (--relay-only hides it next time).")
		case ReasonDirectWebRTC:
			fmt.Fprintln(w, "\nDirect connection to the browser (WebRTC): the relay no longer carries the files, and the other side can see this machine's IP address (--relay-only hides it next time).")
		case ReasonDirectLost:
			fmt.Fprintln(w, "\nThe direct connection dropped; the share goes on through the relay from the last verified piece.")
		case ReasonNoRoute:
			fmt.Fprintln(w, "\nNo direct connection between the two devices; the share goes through the relay.")
		case ReasonUDPBlocked:
			fmt.Fprintln(w, "\n"+TextUDPBlocked+": the relay connection could not use UDP (QUIC) on this lossy or far path, so the share goes slowly over TCP; a network that lets UDP through (another Wi-Fi, no VPN) is faster next time.")
		case ReasonPeerRelayOnly:
			fmt.Fprintln(w, "\nThe other side connects through the relay only; the share goes through the relay.")
		case ReasonFinishedEarly:
			fmt.Fprintln(w, "\nThe transfer finished through the relay before a direct connection was ready.")
		case ReasonRelayFaster:
			fmt.Fprintln(w, "\nThe relay measured clearly faster than the direct connection; the share goes through the relay.")
		}
	}
}

// pathLine is pathLine of o's share: of one that goes only directly, the
// relay's lines are not true.
func (o offer) pathLine(w io.Writer) PathFunc {
	say := pathLine(w)
	if o.Direct <= 0 {
		return say
	}
	return func(direct bool, reason string) {
		switch reason {
		case ReasonDirectLAN, ReasonDirectInternet, ReasonPunched:
			say(direct, reason)
		case ReasonDirectLost:
			fmt.Fprintf(w, "\nThe direct connection dropped. This share goes only directly, so it waits for another one, %d minutes at most, and goes on from the last verified piece; Ctrl-C stops it.\n", int(receiveOutage/time.Minute))
		}
	}
}

// localPathLine is pathLine of a local share, which has one path.
func localPathLine(w io.Writer) PathFunc {
	return func(bool, string) {
		fmt.Fprintln(w, "\nDirect connection over the local network.")
	}
}

// netLine prints what a share says of its network (NetFunc): this
// machine's stall or the other device's, each with its next step (whose
// network to check; nothing to run: the share goes on by itself), and
// that it resumed.
func netLine(w io.Writer) NetFunc {
	return func(reason string) {
		switch reason {
		case ReasonNetworkStalled:
			fmt.Fprintln(w, "\nNo connection: nothing was acknowledged for "+stallAfter+" and the relay is not heard either. Check this machine's network (Wi-Fi, cable, VPN); the transfer resumes by itself once it answers, and Ctrl-C stops it.")
		case ReasonPeerStalled:
			fmt.Fprintln(w, "\nThe other device stopped responding: it answered nothing for "+stallAfter+", while this machine still reaches the relay. Ask them to check their network; the transfer resumes by itself once they answer, and Ctrl-C stops it.")
		case ReasonLocalStalled:
			fmt.Fprintln(w, "\nThe other device does not answer: nothing was acknowledged for "+stallAfter+". Keep both devices on the same network; the transfer resumes by itself, and Ctrl-C stops it.")
		case ReasonPeerPaused:
			fmt.Fprintf(w, "\nThe other device paused Ferryit (it left the app). The transfer goes on from here once it is back, within %d minutes; Ctrl-C stops it.\n", int(anonshare.ParkFor/time.Minute))
		case ReasonSenderPaused:
			fmt.Fprintf(w, "\nThe sender's phone paused Ferryit. Ask them to open Ferryit: the share then goes on by itself, with this code. This waits up to %d minutes; Ctrl-C stops it.\n", int(anonshare.ParkFor/time.Minute))
		case ReasonPeerBack:
			fmt.Fprintln(w, "\nThe other device is back; the share goes on.")
		case ReasonNetworkResumed:
			fmt.Fprintln(w, "\nThe transfer is moving again.")
		}
	}
}

// linkNetLine is netLine of a download by a link.
func linkNetLine(w io.Writer) NetFunc {
	line := netLine(w)
	return func(reason string) {
		if reason == ReasonPeerStalled {
			fmt.Fprintln(w, "\nThe machine that serves the link answers nothing now: it may be off, or start again. The transfer resumes by itself once it answers, within "+linkOutage.String()+"; Ctrl-C stops it, and the same link goes on later.")
			return
		}
		line(reason)
	}
}

// stallAfter is share.StallAfter in words.
var stallAfter = fmt.Sprintf("%d s", int(share.StallAfter/time.Second))

// sendDead words a send that ended as ErrNetworkDead; again is the
// command that shares the same files.
func sendDead(again string) error {
	return errors.New("no connection: nothing was acknowledged until the share gave up, so it stopped; check this machine's network, then run " + again + " (a receiver that kept what it verified continues from there)")
}

// freeNote is ", N free" for a known free space, else "".
func freeNote(free int64) string {
	if free < 0 {
		return ""
	}
	return ", " + size(free) + " free"
}
