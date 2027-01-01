// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// The other direction of a pairing:
// this machine sends to a device that lets it. The key is its inbox's, so
// whichever program has the inbox's store sends: nfltr, or the app.

// ToDevice is what a caller of SendToDevice is told. Each func may be nil.
type ToDevice struct {
	// Waiting: Ferryit is not open on the device called name. Ask its person to
	// open it: the send starts by itself then, which Started says.
	Waiting func(name string)
	Started func()
	// Kept, before anything is sent: while Ferryit is closed on the device called
	// name, the files go to a computer of its person, which keeps them locked until
	// the device has them. copy: one that they may go to then keeps a copy that it
	// can open. nil:
	// nobody would be told, and the files wait here for the device alone.
	Kept func(name string, copy bool)
	// Keeping has the bytes, sealed, that are at that computer, of all: Ferryit is
	// closed on the device, and the files go there now. Started ends it, and
	// Waiting where the computer did not take them.
	Keeping func(done, total int64)
	// Progress has the bytes that are there, of all.
	Progress func(done, total int64)
	// Files is what is sent, once it was read, before the first dial.
	Files func([]xfer.Entry)
	// File: n more bytes of the entry at index went; a cut has some go twice.
	File func(index int, n int64)
	// Path and Network are a share's (anoncli.Incoming).
	Path    anoncli.PathFunc
	Network anoncli.NetFunc
	// RelayOnly: no address of this machine is sent.
	RelayOnly bool
}

// SentToDevice is what arrived.
type SentToDevice struct {
	Name    string
	Files   int
	Bytes   int64
	Already bool // it was all there before
	// Until is when the computer of the device's person deletes the files if the
	// device does not fetch them (Unix seconds): they are there, and not on the
	// device yet. 0: the device has them.
	Until int64
	Copy  bool // and that one then keeps a copy that it can open
}

// ErrDeviceEnded is a device that was removed, there or here: neither sends to
// the other any more.
var ErrDeviceEnded = errors.New("the two are not paired any more: it was removed there, or here")

// deviceLook is how often a send looks whether its device was removed here.
const deviceLook = time.Second

// noticeWait is how long a send that ended waits for what the device says of its
// person's computer.
const noticeWait = 5 * time.Second

// SendToDevice sends files, or directories, to the paired device of grant id
// until it has them. It waits for a phone that is closed, until ctx ends. The
// same files sent again go on where they stopped. inboxd.ErrNoGrant,
// inboxd.ErrNoWay, ErrDeviceEnded and anoncli.ErrPath, a file that cannot be read,
// are its own errors; the device's refusal is an *xfer.Refusal.
func SendToDevice(ctx context.Context, id string, files []string, tell ToDevice) (SentToDevice, error) {
	s := grantsBeside(inboxLogPath())
	g, err := s.Read(id)
	if err != nil {
		return SentToDevice{}, err
	}
	out := SentToDevice{Name: termtext.Safe(g.Name)}
	if g.Over(time.Now()) != nil {
		return out, ErrDeviceEnded
	}
	to, err := s.To(g)
	if err != nil {
		return out, err
	}
	if err := pinOwnRelay(); err != nil {
		return out, err
	}
	src, err := xfer.NewSource(files)
	if err != nil {
		return out, anoncli.ErrPath{Err: err}
	}
	wait := anoncli.AwayWait{Waiting: func() {
		if tell.Waiting != nil {
			tell.Waiting(out.Name)
		}
	}}
	kept := &inboxd.KeptFor{S: s, To: to, Phone: g.Device, RelayOnly: tell.RelayOnly, Name: out.Name, Src: src, Progress: tell.Keeping, Wait: &wait,
		Forget: func() { noticed(s, id, nil) }}
	if all := inboxd.NoticeOf(g.Buffer, g.Device, to.Device.Public().(ed25519.PublicKey), time.Now()); len(all) > 0 && tell.Kept != nil { //nolint:forcetypeassert // an Ed25519 key's
		kept.Notice = g.Buffer
		tell.Kept(out.Name, inboxd.Copies(all))
	}
	ctx, end := context.WithCancelCause(ctx)
	defer end(nil)
	go func() {
		t := time.NewTicker(deviceLook)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if g, err := s.Read(id); err != nil || g.Over(time.Now()) != nil {
					end(ErrDeviceEnded)
				}
			}
		}
	}()
	_, total := src.Files()
	if tell.Files != nil {
		tell.Files(src.Manifest.Entries)
	}
	for {
		o := &anoncli.InboxSend{Grant: to, RelayOnly: tell.RelayOnly, Gone: anoncli.AwayGone, OnStart: tell.Started, OnFile: tell.File, OnPath: tell.Path, OnNetwork: tell.Network, OnBytes: func(n int64) {
			if tell.Progress != nil {
				tell.Progress(n, total)
			}
		}}
		got, err := o.Run(ctx, src)
		if err == nil {
			out.Files, out.Bytes, out.Already = got.Files, got.Bytes, got.Sent == 0
			soon, stop := context.WithTimeout(ctx, noticeWait)
			defer stop()
			if about, err := anoncli.LookInbox(soon, to); err == nil { // its computer may do another thing now
				noticed(s, id, about.Buffer)
			}
			return out, nil
		}
		if ctx.Err() != nil {
			return out, context.Cause(ctx)
		}
		if deviceEnded(err) {
			return out, errors.Join(ErrDeviceEnded, s.EndedThere(id, time.Now()))
		}
		if no, ok := errors.AsType[*xfer.Refusal](err); ok && no.Word == inboxd.RefusedOff { // it tells this machine so itself
			return out, inboxd.ErrNoWay
		}
		if kept.Comes(ctx, err) {
			continue
		}
		if wait.Away(ctx, err, o.RelayHeard()) {
			if left, err := kept.Leave(ctx); err == nil {
				out.Files, out.Bytes = src.Files()
				out.Already, out.Until, out.Copy = left.Has, left.Ends, left.Copy && !left.Has
				return out, nil
			} else if ctx.Err() != nil {
				return out, context.Cause(ctx)
			}
		}
		if !wait.Again(ctx, err, o.RelayHeard()) {
			return out, err
		}
	}
}

// deviceEnded is whether err is a device's word that it ended the pairing.
func deviceEnded(err error) bool {
	no, ok := errors.AsType[*xfer.Refusal](err)
	return ok && (no.Word == inboxd.RefusedRevoked || no.Word == inboxd.RefusedNotPaired)
}

// AskLeft asks the computers that keep files which this machine sent to a phone
// what became of them, each at most once an hour, and is what is known of all of
// them. It returns once each answered or was not reached, or ctx ended.
func AskLeft(ctx context.Context, relayOnly bool) []inboxd.LeftFiles {
	s := grantsBeside(inboxLogPath())
	if len(s.Left()) == 0 || pinOwnRelay() != nil {
		return s.Left()
	}
	q := inboxd.AskLeft{S: s, RelayOnly: relayOnly}
	for _, name := range []string{inboxd.DevicesDoor, inboxd.ParkedDoor} {
		var d inboxd.Door
		if inboxd.ReadJSON(s.Path(name, ".door"), &d) == nil && len(d.Key) == ed25519.SeedSize {
			q.From = append(q.From, ed25519.NewKeyFromSeed(d.Key))
		}
	}
	_ = q.Run(ctx) // it is asked again the next time
	return s.Left()
}

func endDevice(s inboxd.Grants, id string) error {
	_, _, err := s.Revoke(id, time.Now())
	return err
}

// noticed keeps the word of the device of grant id on the computers that take
// files for it (nil: none does).
func noticed(s inboxd.Grants, id string, notice []byte) {
	if g, err := s.Read(id); err == nil && !bytes.Equal(g.Buffer, notice) {
		_, _ = s.Keep(id, time.Now(), func(g *inboxd.Grant) { g.Buffer = notice }) // it is asked again at the next start
	}
}

// AskDevices asks each device that this machine can send to, or could until it
// was switched off there, whether it still lets it, and ends the pairing with one
// that says no: it may have been removed there. It returns once each answered or
// cannot be reached. The server of the inbox runs it as it begins; an app may
// when it shows its list.
func AskDevices(ctx context.Context) {
	s := grantsBeside(inboxLogPath())
	if pinOwnRelay() != nil {
		return
	}
	var all sync.WaitGroup
	defer all.Wait()
	for _, g := range s.All() {
		to, err := s.ToAsk(g)
		if err != nil || g.Over(time.Now()) != nil {
			continue
		}
		all.Go(func() {
			about, err := anoncli.LookInbox(ctx, to)
			if deviceEnded(err) {
				_ = s.EndedThere(g.ID, time.Now()) // it is asked again at the next start
			} else if err == nil && g.Back != "" {
				noticed(s, g.ID, about.Buffer)
			}
		})
	}
}

// deviceNamed is the paired device that a person means by to, its grant's id or
// its name.
func deviceNamed(s inboxd.Grants, to string, now time.Time) (g inboxd.Grant, err error) {
	if inboxd.IsGrantID(to) {
		if g, err = s.Read(to); errors.Is(err, inboxd.ErrNoGrant) {
			err = fmt.Errorf("there is no %s: nfltr inbox grants lists the paired devices", to)
		}
		return g, err
	}
	var found []string
	for _, x := range s.All() {
		if x.Holder == inboxd.HolderDevice && x.Over(now) == nil && x.Name == to {
			g, found = x, append(found, x.ID)
		}
	}
	switch len(found) {
	case 0:
		return g, fmt.Errorf("no paired device is called %q: nfltr inbox grants lists them; nfltr inbox pair pairs one", termtext.Safe(to))
	case 1:
		return g, nil
	}
	return g, fmt.Errorf("%d paired devices are called %q: name one by its grant, %s", len(found), termtext.Safe(to), strings.Join(found, " or "))
}

const toDeviceHelp = `nfltr inbox send --to: send files of this machine to a paired device

Usage:
  nfltr inbox send --to <grant or name> <file>...

The device let this machine send when the two were paired, or later in its app
(nfltr inbox grants says so under BOTH WAYS). A phone takes files while Ferryit
is open there. Until then this waits, and starts by itself; or, where a
computer keeps files for the phone (nfltr inbox on --for-phones, there), the files
go there and wait locked: only the phone can open them. Run again, it goes on
where it stopped and sends nothing twice.

Examples:
  nfltr inbox send --to g2 photo.jpg
  nfltr inbox send --to "Ana's phone" report.pdf pictures/
`

func isToFlag(a string) bool {
	return a == "--to" || a == "-to" || strings.HasPrefix(a, "--to=") || strings.HasPrefix(a, "-to=")
}

// inboxSendTo is nfltr inbox send --to.
func inboxSendTo(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("nfltr inbox send", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, toDeviceHelp) }
	to := fs.String("to", "", "")
	files, err := cliutil.ParseInterspersed(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	fail := func(err error) int { fmt.Fprintf(stderr, "Error: %v\n", termtext.Long(err.Error())); return 1 }
	switch {
	case err != nil:
		return 1
	case *to == "":
		return fail(errors.New("--to: name the device (nfltr inbox grants lists them)"))
	case len(files) == 0:
		return fail(errors.New("name the files: nfltr inbox send --to <grant or name> <file>..."))
	}
	for _, f := range files {
		if _, err := os.Stat(f); err != nil {
			if itemWord(f) {
				return fail(fmt.Errorf("%s: --to sends files of this machine, by their path, and no item: nfltr inbox lists where an item is", termtext.Safe(f)))
			}
			return fail(err)
		}
	}
	g, err := deviceNamed(grantsBeside(inboxLogPath()), *to, time.Now())
	if err != nil {
		return fail(err)
	}
	name := termtext.Safe(g.Name)
	got, err := SendToDevice(anoncli.WithLinkedPasses(ctx, anoncli.PassFile()), g.ID, files, ToDevice{
		Waiting: func(name string) {
			fmt.Fprintf(stderr, "Open Ferryit on %s: the send starts by itself then. Ctrl-C stops it.\n", name)
		},
		Kept: func(name string, copy bool) {
			if copy {
				fmt.Fprintf(stderr, "If Ferryit is closed on %s, a computer of its person takes the files. One that they may go to keeps a copy that it can open once the phone has them. Ctrl-C stops the send.\n", name)
			}
		},
		Started: sync.OnceFunc(func() { fmt.Fprintf(stderr, "Sending to %s.\n", name) }),
	})
	switch {
	case err == nil && got.Until != 0:
		then := ""
		if got.Copy {
			then = " Once the phone has them, that computer keeps a copy that it can open."
		}
		fmt.Fprintf(stderr, "Ferryit is closed on %s: a computer of its person keeps the files, locked, until it opens there, at most until %s.%s Next: nfltr inbox says whether they arrived.\n", name, time.Unix(got.Until, 0).Local().Format("2006-01-02"), then)
		return 0
	case err == nil && got.Already:
		fmt.Fprintf(stderr, "Already there: %s has these files from before.\n", name)
		return 0
	case err == nil:
		fmt.Fprintf(stderr, "Sent to %s: %d file%s, %s.\n", name, got.Files, plural(got.Files), inboxd.Size(got.Bytes))
		return 0
	case errors.Is(err, ErrDeviceEnded):
		return fail(fmt.Errorf("%s: %w. Pair again: nfltr inbox pair", name, err))
	case errors.Is(err, inboxd.ErrNoWay):
		return fail(fmt.Errorf("%s does not let this machine send to it. On the phone: open Ferryit, then My devices, and let this computer send. A device that was never asked is paired again: nfltr inbox pair", name))
	case ctx.Err() != nil:
		return fail(errors.New("stopped. What arrived is kept there: run the same command again to go on"))
	}
	if _, cut := errors.AsType[*push.CutError](err); cut {
		return fail(fmt.Errorf("%w. Run the same command again: it goes on where it stopped", err))
	}
	return fail(err)
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
