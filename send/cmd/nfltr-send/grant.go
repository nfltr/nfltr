// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

// Sending into an inbox outside the sender's organisation: with a link, or as a device that was paired
// with it once.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/share"
	"github.com/nfltr/nfltr/send/xfer"
)

func senderKeyPath() string { return filepath.Join(filepath.Dir(nfltrConfigPath()), "send.key") }

// loadSenderKey is this user's own secret, made on first use beside the nfltr
// config (0600).
func loadSenderKey() (push.Secret, error) {
	path := senderKeyPath()
	read := func() (push.Secret, error) {
		b, err := os.ReadFile(path) // #nosec G304 -- beside this user's config
		if err == nil && len(b) != 32 {
			err = fmt.Errorf("%s is not this device's key any more: delete it, then pair again with each inbox (nfltr-send pair)", path)
		}
		return b, err
	}
	k, err := read()
	if !errors.Is(err, fs.ErrNotExist) {
		return k, err
	}
	if err := writeNew(path, push.NewSecret()); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	return read() // the one that is there: another run may have made it meanwhile
}

// writeNew writes b to path, 0600, whole or not at all, and never over a
// file.
func writeNew(path string, b []byte) error {
	tmp, err := writeTemp(path, b)
	if err != nil {
		return err
	}
	defer os.Remove(tmp) //nolint:errcheck
	if err := os.Link(tmp, path); err == nil || errors.Is(err, fs.ErrExist) {
		return err
	}
	if _, err := os.Lstat(path); err == nil { // a disk with no hard links
		return fs.ErrExist
	}
	return os.Rename(tmp, path)
}

func writeTemp(path string, b []byte) (string, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory, owner only
		return "", err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*") // 0600
	if err != nil {
		return "", err
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// pairedInbox is an inbox this device was paired with, by its name in
// inboxes.json.
type pairedInbox struct {
	Address string `json:"address"`
	Grant   string `json:"grant"`
	Expires int64  `json:"expires"`
}

func pairedPath() string { return filepath.Join(filepath.Dir(nfltrConfigPath()), "inboxes.json") }

func loadPaired() (map[string]pairedInbox, error) {
	m := map[string]pairedInbox{}
	b, err := os.ReadFile(pairedPath()) // #nosec G304 -- beside this user's config
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &m)
	}
	return m, err
}

// savePaired keeps x under name, or name-2 and so on when that is another
// inbox's, and returns the name.
func savePaired(name string, x pairedInbox) (string, error) {
	m, err := loadPaired()
	if err != nil {
		return "", err
	}
	free := name
	for i := 2; ; i++ {
		if old, ok := m[free]; !ok || old.Address == x.Address {
			break
		}
		free = fmt.Sprintf("%s-%d", name, i)
	}
	m[free] = x
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	tmp, err := writeTemp(pairedPath(), b)
	if err != nil {
		return "", err
	}
	return free, os.Rename(tmp, pairedPath())
}

// inboxOf is where send goes and what is left to send: to the paired inbox
// named to, or to the link that args begin with; nil: neither, the files are
// served.
func inboxOf(to string, args []string) (g *push.Grant, files []string, err error) {
	var a capaddr.Address
	switch {
	case to != "":
		m, err := loadPaired()
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", pairedPath(), err)
		}
		x, ok := m[to]
		if !ok {
			known := "none is paired yet"
			if len(m) > 0 {
				known = "paired are: " + strings.Join(slices.Sorted(maps.Keys(m)), ", ")
			}
			return nil, nil, fmt.Errorf("--to %s: no inbox of that name (%s). To pair one: nfltr inbox pair, there, then nfltr-send pair here", to, known)
		}
		if a, err = capaddr.Parse(x.Address); err != nil {
			return nil, nil, fmt.Errorf("%s: %s has no address: pair it again (nfltr-send pair)", pairedPath(), to)
		}
	case len(args) > 0 && looksLikeLink(args[0]):
		if a, err = push.ParseLinkInto(args[0]); err != nil {
			return nil, nil, fmt.Errorf("send: %w", err)
		}
		args = args[1:]
	default:
		return nil, args, nil
	}
	if len(args) == 0 {
		return nil, nil, errors.New("send: name the files and directories to send after the link")
	}
	k, err := loadSenderKey()
	if err != nil {
		return nil, nil, err
	}
	g = &push.Grant{Address: a, Secret: k.Transfers()}
	if to != "" {
		g.Device = k.Device()
	}
	return g, args, nil
}

// looksLikeLink is whether a person meant s as a link, whole or not. A bare
// address counts only when it is one: a file may be named nf1...
func looksLikeLink(s string) bool {
	if strings.HasPrefix(s, capaddr.LinkBase) {
		return true
	}
	_, err := push.ParseLinkInto(s)
	return err == nil
}

// sendInto sends src to the inbox of g, and prints its receipt on out.
func sendInto(ctx context.Context, cfg nfnet.Config, mode nfnet.DirectMode, g push.Grant, src *xfer.Source, out, errw io.Writer) int {
	cfg.Relay = g.Address.Relay // --cert-sha256 verifies the address's relay
	t := nfnet.Target{Kind: nfnet.AddressTarget, Address: g.Address}
	_, total := src.Files()
	ds, err := newDialers(cfg)
	if err != nil {
		return failTo(errw, false, 1, err)
	}
	defer ds.Close() //nolint:errcheck
	var path atomic.Value
	path.Store("")
	m := newMeter(errw, isTerminal(errw), "sent", func() (string, int) { return path.Load().(string), ds.inUse() })
	errw = m
	pulse := netLines(errw, theInbox)
	defer pulse.Stop()
	var opens share.Opens // a relay over its limit for this address: waited out, never an end
	dial := func(ctx context.Context) (push.Conn, error) {
		var s *session
		ended, err := opens.Open(ctx, func(ctx context.Context, extra bool) error {
			d, release := ds.take()
			bound, cancel := context.WithTimeout(ctx, openBound(mode))
			defer cancel()
			c, err := d.DialTarget(bound, t, nfnet.DialOptions{Direct: mode, Extra: extra})
			if err != nil {
				release()
				return err
			}
			s = ds.session(c, release)
			s.rw = share.NotePulse(c, pulse)
			return nil
		})
		if err != nil {
			return nil, err
		}
		release := s.release
		s.release = func() { release(); ended() }
		path.Store(s.Info().Path)
		return s, nil
	}
	got, err := g.Deliver(ctx, src, push.Delivery{Dial: dial,
		Started: func() {
			pulse.Start()
			m.start(total, 0)
			m.run(progressEvery(m.tty))
		},
		Progress: func(held int64) { m.wrote(held, held) }})
	m.stop()
	if err != nil {
		code, err := notDelivered(ctx, err, cfg.Relay)
		return failTo(errw, false, int(code), err)
	}
	fmt.Fprintf(errw, "delivered: %d %s, %d bytes. The inbox's receipt, with the BLAKE3 of what it has:\n", got.Files, filesWord(got.Files), got.Bytes)
	fmt.Fprintf(out, "%s %s\n", got.Receipt.ID, got.Receipt.Hash)
	return 0
}

// notDelivered is the exit status and the words of a send into an inbox at
// relay that ended with err (push.Grant.Deliver).
func notDelivered(ctx context.Context, err error, relay string) (nfnet.Code, error) {
	const again = "run the same command again: it sends only what is missing"
	if no, ok := errors.AsType[*xfer.Refusal](err); ok {
		return nfnet.CodeRefused, fmt.Errorf("the inbox refused it: %s", termtext.Safe(no.Message))
	}
	if cut, ok := errors.AsType[*push.CutError](err); ok {
		why := "the connection to the inbox was lost (" + cut.Err.Error() + ")"
		if ctx.Err() != nil {
			why = "stopped"
		}
		switch {
		case !cut.Began && ctx.Err() != nil:
			return nfnet.CodeReset, errors.New("stopped: nothing was sent")
		case !cut.Began:
			return nfnet.Code(codeOr(cut.Err, nfnet.CodeUnreachable)), relayHint(cut.Err, relay)
		case cut.Landed:
			return nfnet.CodeReset, fmt.Errorf("%s before the inbox said whether the files arrived. To know, run the same command again: it gives the receipt when they are there, and sends only what is missing", why)
		}
		return nfnet.CodeReset, fmt.Errorf("%s: the files are not there yet; %s", why, again)
	}
	switch {
	case errors.Is(err, push.ErrNotInbox), errors.Is(err, push.ErrNoReceipt):
		return nfnet.CodeRefused, err
	case errors.Is(err, push.ErrAway):
		return nfnet.CodeNotFound, fmt.Errorf("%w. Try again later (%s); if it stays so, ask its owner", push.ErrAway, again)
	case errors.Is(err, xfer.ErrChanged):
		return nfnet.CodeReset, fmt.Errorf("%w: nothing was delivered; send it again", err)
	}
	return nfnet.Code(codeOr(err, nfnet.CodeUnreachable)), relayHint(err, relay)
}

// pairClient is the client of the relay named host in a QR (a test's own): a
// listed share relay by its identity key, another by its certificate, or by
// pin, that certificate's.
var pairClient = func(host, pin string) *anonshare.Client {
	for _, r := range relaylist.Builtin.Relays {
		if r.Host() == host {
			return shareClient(r.URL, r.Pin)
		}
	}
	return &anonshare.Client{Base: "https://" + host, HTTP: relaytrust.Client(&http.Client{Transport: relaytrust.Transport(pin)})}
}

// pairCmd is nfltr-send pair: this device may send to the inbox that shows
// the QR from now on, and only this device with it.
func pairCmd(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("nfltr-send pair", flag.ContinueOnError)
	pin := fs.String("cert-sha256", env(relaytrust.PinEnv, loadSavedRelay().Pin), "accept the relay certificate with this SHA-256 `fingerprint` (a private relay's); $"+relaytrust.PinEnv+", else the saved relay's")
	host, _ := os.Hostname()
	name := fs.String("name", host, "this device's `name`, as the inbox shows it")
	if help, err := parse(fs, args); help || err != nil {
		if help {
			return 0
		}
		return fail(1, err)
	}
	if fs.NArg() > 1 {
		return fail(1, errors.New("pair: more than one text: run nfltr-send pair with nothing after it, then paste the line under the inbox's QR"))
	}
	text := fs.Arg(0)
	if fs.NArg() == 0 { // no other user of this machine sees it there, as each sees a command line
		if text = pastedPair(os.Stdin, os.Stderr, isTerminal(os.Stdin)); text == "" {
			return fail(1, errors.New("pair: nothing was given: run nfltr-send pair, then paste the line under the inbox's QR (nfltr inbox pair, there, shows it)"))
		}
	}
	if inboxgrant.CheckName(*name) != nil {
		return fail(1, fmt.Errorf("pair: --name: want 1 to %d bytes of printable text", inboxgrant.MaxName))
	}
	if *pin != "" {
		if _, err := relaytrust.ParsePin(*pin); err != nil {
			return fail(1, fmt.Errorf("--cert-sha256: %w", err))
		}
	}
	return pairWith(ctx, text, *name, *pin, os.Stderr)
}

// pastedPair reads the line under an inbox's QR from in.
func pastedPair(in io.Reader, errw io.Writer, tty bool) string {
	if tty {
		fmt.Fprint(errw, "Paste the line under the inbox's QR: ")
	}
	line, _ := bufio.NewReader(io.LimitReader(in, 64<<10)).ReadString('\n')
	return strings.TrimSpace(line)
}

func pairWith(ctx context.Context, text, name, pin string, errw io.Writer) int {
	fail := func(code nfnet.Code, err error) int { return failTo(errw, false, int(code), err) }
	q, err := inboxgrant.ParseQR(strings.TrimSpace(text))
	if err != nil {
		return fail(nfnet.CodeUsage, errors.New("pair: that is not an inbox's pairing QR: copy the whole text under the QR that nfltr inbox pair shows"))
	}
	k, err := loadSenderKey()
	if err != nil {
		return fail(nfnet.CodeUsage, err)
	}
	me := inboxgrant.Device{Name: name, Kind: inboxgrant.KindComputer, Key: k.Device().Public().(ed25519.PublicKey)}
	d, terms, err := push.Read(ctx, pairClient(q.Host, pin), q, me, func(d inboxgrant.Door) {
		fmt.Fprintf(errw, "Now confirm on %s, where the QR is: press Enter there.\n", termtext.Safe(d.Name))
	})
	if err != nil {
		return fail(nfnet.CodeRefused, err)
	}
	saved, err := savePaired(d.Name, pairedInbox{Address: d.Address, Grant: terms.Grant, Expires: terms.Expires})
	if err != nil {
		return fail(nfnet.CodeUsage, fmt.Errorf("%s took this device, but that could not be saved here (%w): end it there (nfltr inbox revoke %s), then pair again", d.Name, err, terms.Grant))
	}
	fmt.Fprintf(errw, "Paired with %s until %s. Next: nfltr-send send --to %s <file>\n", termtext.Safe(saved), time.Unix(terms.Expires, 0).Local().Format("2006-01-02"), termtext.Safe(quoted(saved)))
	return 0
}

// quoted is s as a shell takes it.
func quoted(s string) string {
	if !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.", r))
	}) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
