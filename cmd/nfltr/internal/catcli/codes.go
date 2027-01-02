// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/xfer"
)

// A code for an item is a share of nfltr send's that nfltr up runs.
// Whoever wants one writes <n>.code; the
// service opens the share, keeps the code in <n>.share until somebody paired
// or it ended, and appends what became of it to <n>.log.

const (
	codesMax = 5               // out at once: a relay lets one address have only a few shares open
	codeWait = 2 * time.Minute // for the service to read the files and open the share
	codeEnd  = 10 * time.Second
)

// The states of a code, as nfltr inbox shows them.
const (
	codeMaking     = "being made"
	codeOut        = "out"
	codeInUse      = "in use"
	codeDownloaded = "downloaded"
	codeExpired    = "expired"
	codeEnded      = "ended"
	codeFailed     = "failed"
)

func codeOver(state string) bool {
	return state == codeDownloaded || state == codeExpired || state == codeEnded || state == codeFailed
}

// codeAsk is <n>.code, written by who wants a code or its end.
type codeAsk struct {
	Made  time.Time `json:"made"`
	Ended bool      `json:"ended,omitempty"`
}

// codeShown is <n>.share, written by the service: the code asked for at Made.
type codeShown struct {
	Made    time.Time `json:"made"`
	Code    string    `json:"code"` // a secret
	Expires time.Time `json:"expires"`
}

// codeNote is the last that was noted of the code a asks for.
func (s items) codeNote(id int, a codeAsk) (last itemNote) {
	for _, n := range s.notes(id) {
		if n.Code == a.Made.UnixNano() {
			last = n
		}
	}
	return last
}

// asks are the codes asked for, by item.
func (s items) asks() map[int]codeAsk {
	out := map[int]codeAsk{}
	es, _ := os.ReadDir(s.dir)
	for _, e := range es {
		n, ok := strings.CutSuffix(e.Name(), ".code")
		id, err := strconv.Atoi(n)
		var a codeAsk
		if ok && err == nil && s.read(id, ".code", &a) == nil {
			out[id] = a
		}
	}
	return out
}

// inboxCode is an item's code as the list shows it: never the code.
type inboxCode struct {
	State   string     `json:"state"` // being made, out, in use, downloaded, expired, ended, failed
	Time    time.Time  `json:"time"`  // since when
	Expires *time.Time `json:"expires,omitempty"`
	Message string     `json:"message,omitempty"` // why it failed
}

func (c *inboxCode) String() string {
	at := c.Time.Local().Format("01-02 15:04")
	switch c.State {
	case codeOut:
		return "code out until " + c.Expires.Local().Format("15:04")
	case codeInUse:
		return "code in use since " + at
	case codeDownloaded:
		return "downloaded with a code " + at
	case codeFailed:
		return "code ended " + at + ": " + c.Message
	}
	return "code " + c.State
}

// codesServed is whether a process on this machine runs the codes (a test's
// own).
var codesServed = func() bool { _, _, up := agenthold.Holder(inboxRelay(), linksHold); return up }

// code is item id's code, nil none. One whose service is gone went with it,
// whether or not that was noted.
func (s items) code(id int, now time.Time) *inboxCode {
	var a codeAsk
	if s.read(id, ".code", &a) != nil {
		return nil
	}
	n := s.codeNote(id, a)
	c := &inboxCode{State: n.State, Time: n.At, Expires: n.Until, Message: n.Error}
	switch {
	case codeOver(c.State):
	case a.Ended:
		c.State = codeEnded
	case c.State == codeOut && c.Expires != nil && !now.Before(*c.Expires):
		c.State = codeExpired
	case !codesServed():
		c.State, c.Message = codeFailed, codeStopped
		if c.Time.IsZero() {
			c.Time = a.Made
		}
	case c.State == "":
		c.State, c.Time = codeMaking, a.Made
	}
	return c
}

// codeStopped is why a code ended whose service did.
const codeStopped = "nfltr stopped or was started again on this machine"

var (
	errCodeEnded   = errors.New("the code was ended")
	errCodeUntaken = errors.New("nfltr on that machine did not take the request")
	errCodeSlow    = fmt.Errorf("it was not ready within %s", codeWait)
	errCodeInUse   = errors.New("somebody is downloading with its code now")
)

func errCodesFull() error {
	return fmt.Errorf("%d codes are out on it, the most at once: wait until one is used or 10 minutes old, or end one there (nfltr inbox lists them; nfltr inbox revoke <item>)", codesMax)
}

func errCodeTooBig(n int64) error {
	return fmt.Errorf("a code gives at most %s (the limit of a share without an account), and this is %s", anonshare.Size(inboxd.LinkBytes), anonshare.Size(anonshare.Over(n, inboxd.LinkBytes)))
}

// codesOut is how many codes are out now.
func (s items) codesOut(now time.Time) (n int) {
	for id := range s.asks() {
		if c := s.code(id, now); c != nil && !codeOver(c.State) {
			n++
		}
	}
	return n
}

// giveCode is a code for item id, open at its relay: the one that is out, or
// a new one that the service makes now.
func (s items) giveCode(id int) *xfer.Link {
	fail := func(err error) *xfer.Link { return &xfer.Link{Item: id, Error: err.Error()} }
	var it item
	if err := s.read(id, ".json", &it); err != nil {
		return fail(errors.New("what arrived could not be noted there"))
	}
	if n := it.bytes(); n > inboxd.LinkBytes {
		return fail(errCodeTooBig(n))
	}
	now := time.Now()
	shown := func(a codeAsk) *xfer.Link {
		var c codeShown
		if s.read(id, ".share", &c) != nil || !c.Made.Equal(a.Made) || !time.Now().Before(c.Expires) {
			return nil
		}
		return &xfer.Link{Code: c.Code, Expires: c.Expires.Unix(), Item: id}
	}
	if c := s.code(id, now); c != nil && !codeOver(c.State) {
		if c.State == codeInUse {
			return fail(errCodeInUse)
		}
		var a codeAsk
		if s.read(id, ".code", &a) == nil {
			if l := shown(a); l != nil {
				return l
			}
		}
	} else if s.codesOut(now) >= codesMax {
		return fail(errCodesFull())
	}
	a := codeAsk{Made: now.UTC()}
	if err := s.write(id, ".code", a); err != nil {
		return fail(err)
	}
	for {
		switch n := s.codeNote(id, a); {
		case n.State == codeOut:
			if l := shown(a); l != nil {
				return l
			}
		case n.Error != "":
			return fail(errors.New(n.Error))
		case codeOver(n.State):
			return fail(errCodeEnded)
		case n.State == "" && time.Since(now) > linkWait:
			_ = s.stopCode(id)
			return fail(errCodeUntaken)
		}
		if time.Since(now) > codeWait {
			_ = s.stopCode(id)
			return fail(errCodeSlow)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// stopCode asks for the end of item id's code.
func (s items) stopCode(id int) error {
	var a codeAsk
	if err := s.read(id, ".code", &a); err != nil {
		return err
	}
	a.Ended = true
	return s.write(id, ".code", a)
}

// endCode ends item id's code and returns once it is over; false: none was
// out.
func (s items) endCode(id int) (bool, error) {
	c := s.code(id, time.Now())
	if c == nil || codeOver(c.State) {
		return false, nil
	}
	if err := s.stopCode(id); err != nil {
		return true, err
	}
	for deadline := time.Now().Add(codeEnd); ; time.Sleep(50 * time.Millisecond) {
		var a codeAsk
		if err := s.read(id, ".code", &a); err != nil {
			return true, err
		}
		if codeOver(s.codeNote(id, a).State) || !codesServed() {
			return true, nil
		}
		if !time.Now().Before(deadline) {
			return true, fmt.Errorf("the code of item %d was told to end, and nfltr on this machine has not said that it did: check nfltr daemon status, then run this again. Restarting nfltr ends every code", id)
		}
	}
}

// codeShare is an open share of an item (anoncli.Outgoing).
type codeShare struct {
	code    string
	expires time.Time
	entries []xfer.Entry
	run     func(ctx context.Context, paired func()) error
	close   func()
}

// pinShareRelay honours a lab's or self-hosted relay's certificate, as nfltr
// send does; once, since it changes the trust of every share here.
var pinShareRelay = sync.OnceValue(func() error { return anoncli.PinRelay(os.Getenv(relaytrust.PinEnv)) })

// Codes opens the shares of the codes: OpenCode, which cmd/nfltr sets. Nil in
// nfltr-browser, which has no nfltr inbox and does not carry nfltr send's
// engine for it: its nfltr up makes no codes, and says so.
var Codes func(ctx context.Context, files []xfer.Item, cache string) (*codeShare, error)

var errNoCodesHere = errors.New("the program that runs this machine's services makes no codes: nfltr up does (nfltr daemon status names the one that runs)")

// OpenCode opens the share: nfltr send's, of these files, at a relay of the
// signed list.
func OpenCode(ctx context.Context, files []xfer.Item, cache string) (*codeShare, error) {
	if err := pinShareRelay(); err != nil {
		return nil, fmt.Errorf("%s: %w", relaytrust.PinEnv, err)
	}
	sh, err := anoncli.ShareFiles(ctx, "", files, cache)
	if err != nil {
		return nil, err
	}
	return &codeShare{
		code: sh.Code, expires: sh.Expires, entries: sh.Entries(),
		run:   func(ctx context.Context, paired func()) error { _, err := sh.Run(ctx, paired, nil); return err },
		close: func() { _ = sh.Close() },
	}, nil
}

// codeServer runs the shares of s's codes while nfltr up runs.
type codeServer struct {
	s     items
	open  func(ctx context.Context, files []xfer.Item, cache string) (*codeShare, error)
	every time.Duration // how often what is asked for is read
}

// run opens a share for each code asked for and ends each that is not wanted
// any more, until ctx ends; it returns once every share told its relay.
func (v codeServer) run(ctx context.Context) {
	type running struct {
		made time.Time
		stop context.CancelCauseFunc
		done chan struct{}
	}
	open, over := map[int]running{}, map[int]time.Time{} // over: nothing is left to do for it
	var all sync.WaitGroup
	defer all.Wait()
	t := time.NewTicker(v.every)
	defer t.Stop()
	for {
		asks := v.s.asks()
		for id, r := range open {
			select {
			case <-r.done:
				delete(open, id)
				over[id] = r.made
				continue
			default:
			}
			if a, ok := asks[id]; !ok || a.Ended || !a.Made.Equal(r.made) {
				r.stop(errCodeEnded)
			}
		}
		for id, a := range asks {
			if _, ok := open[id]; ok || over[id].Equal(a.Made) {
				continue
			}
			switch n := v.s.codeNote(id, a); {
			case codeOver(n.State):
				over[id] = a.Made
			case a.Ended:
				v.note(id, a, itemNote{State: codeEnded})
			case n.State != "": // an earlier nfltr up's: its share went with it
				v.note(id, a, itemNote{State: codeFailed, Error: codeStopped})
			case time.Since(a.Made) > linkWait: // who asked has given up
				v.note(id, a, itemNote{State: codeFailed, Error: errCodeUntaken.Error()})
			default:
				cctx, stop := context.WithCancelCause(ctx)
				r := running{a.Made, stop, make(chan struct{})}
				open[id] = r
				all.Go(func() {
					defer close(r.done)
					defer stop(nil)
					v.serve(cctx, id, a)
				})
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// note notes n of the code a asks for; the file with the code goes first
// once nobody can use it any more.
func (v codeServer) note(id int, a codeAsk, n itemNote) {
	if n.State != codeOut {
		if err := os.Remove(v.s.path(id, ".share")); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Default().Warn("inbox: a used code stays on the disk", "item", id, "err", err)
		}
	}
	n.At, n.Code = time.Now().UTC(), a.Made.UnixNano()
	if err := v.s.note(id, n); err != nil {
		slog.Default().Warn("inbox: what became of a code is not noted", "item", id, "err", err)
	}
}

// serve is the one share of the code a asks for, until it ended.
func (v codeServer) serve(ctx context.Context, id int, a codeAsk) {
	v.note(id, a, itemNote{State: codeMaking})
	err := v.share(ctx, id, a)
	n := itemNote{State: codeFailed}
	switch cause := context.Cause(ctx); {
	case err == nil:
		n.State = codeDownloaded
	case cause == errCodeEnded: //nolint:errorlint // our own sentinel, never wrapped
		n.State = codeEnded
	case cause != nil:
		n.Error = codeStopped
	case errors.Is(err, anonshare.ErrExpired):
		n.State = codeExpired
	case errors.Is(err, anonshare.ErrWrongGuess):
		n.Error = "somebody tried a wrong code, and nothing was sent"
	case errors.Is(err, anonshare.ErrDeclined):
		n.Error = "the receiver declined"
	default:
		n.Error = err.Error()
	}
	if n.Error != "" {
		slog.Default().Warn("inbox: a code ended", "item", id, "why", n.Error)
	}
	v.note(id, a, n)
}

func (v codeServer) share(ctx context.Context, id int, a codeAsk) error {
	var it item
	if err := v.s.read(id, ".json", &it); err != nil {
		return err
	}
	if err := it.check(); err != nil {
		return err
	}
	if v.open == nil {
		return errNoCodesHere
	}
	sh, err := v.open(ctx, it.files(v.s.dir), v.s.dir)
	if err != nil {
		return err
	}
	if err := it.same(sh.entries); err != nil {
		sh.close()
		return err
	}
	if err := v.s.write(id, ".share", codeShown{Made: a.Made, Code: sh.code, Expires: sh.expires}); err != nil {
		sh.close()
		return err
	}
	v.note(id, a, itemNote{State: codeOut, Until: &sh.expires})
	if err = sh.run(ctx, func() { v.note(id, a, itemNote{State: codeInUse}) }); err != nil {
		sh.close() // a relay lost before a receiver came leaves it open; after a download it would wait for the drain
	}
	return err
}

// noCodes is why the inbox makes no code now ("": it does), as the sender
// that asks for one reads it.
func (l *inboxLog) NoCodes() string {
	switch {
	case l == nil:
		return "this service makes no codes, and nothing was sent: only a machine's inbox does (nfltr inbox on --links, there). Or send without --code"
	case !l.links():
		return "codes are off there, and nothing was sent: turn links and codes on there (nfltr inbox on --links), or send without --code"
	case Codes == nil:
		return errNoCodesHere.Error() + ". Nothing was sent; without --code it would be"
	case itemsBeside(l.path).codesOut(time.Now()) >= codesMax:
		return errCodesFull().Error() + ". Nothing was sent; without --code it would be"
	}
	return ""
}

// codeFits refuses an offer that a code was asked for and cannot give.
func codeFits(code bool, m xfer.Manifest) error {
	if n := (item{Entries: m.Entries}).bytes(); code && n > inboxd.LinkBytes {
		return fmt.Errorf("%w: send it in parts, or without --code", errCodeTooBig(n))
	}
	return nil
}

func isCodeFlag(a string) bool { return a == "--code" || a == "-code" }

// inboxSendCode is nfltr inbox send <item>... --code: a code for it, which
// words name in a command. id is its number, asked for once a code can be made.
func inboxSendCode(s items, it item, words string, id func() (int, error), stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 1
	}
	if n := it.bytes(); n > inboxd.LinkBytes {
		return fail(fmt.Errorf("%w: send it to a machine: nfltr inbox send %s <machine>", errCodeTooBig(n), words))
	}
	if !codesServed() {
		return fail(errors.New("nothing on this machine would run the share: nfltr up does, as this machine's service. Start it (nfltr daemon install; nfltr daemon status), then run this again"))
	}
	n, err := id()
	if err != nil {
		return fail(err)
	}
	l := s.giveCode(n)
	if l.Error != "" {
		return fail(fmt.Errorf("no code: %s. Then run this again: nfltr inbox send %d --code", strings.TrimSuffix(l.Error, "."), n))
	}
	if err := connectcli.PrintCode(stdout, stderr, *l, "this machine", fmt.Sprintf("with: nfltr inbox revoke %d", n)); err != nil {
		return fail(err)
	}
	return 0
}
