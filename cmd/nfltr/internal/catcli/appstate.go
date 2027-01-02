// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"cmp"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/internal/adapters/s3"
	"github.com/nfltr/nfltr/relay/client/agent"
)

// What the app shows of the inbox beside its lists: whether it waits for phones, why not, and whether a file comes
// in. The process that serves the inbox, nfltr up or the app, writes it down
// beside the grants, and whichever process asks reads it there: each door's
// word (doorWord), the machine's own (machineWord), and the file that says that
// a transfer arrives.

// Why the inbox keeps phones out (AppInbox.Why).
const (
	WhyAway      = inboxd.WhyAway
	WhyNotServed = inboxd.WhyNotServed
	WhyMany      = inboxd.WhyMany
	WhyFull      = inboxd.WhyFull
	WhySpent     = "spent" // the network's free limit of the day is used up: a phone with a direct path still sends
)

// AppWhy is a pairing that did not begin, by its word.
type AppWhy struct {
	Why string
	Err error
}

func (e *AppWhy) Error() string { return e.Err.Error() }
func (e *AppWhy) Unwrap() error { return e.Err }

// whyNoPair is the word for why a pairing with no account did not begin.
func whyNoPair(err error) string {
	switch err := anoncli.Spent(err); {
	case errors.As(err, new(anoncli.ErrSharesBusy)):
		return WhyFull
	case errors.As(err, new(anoncli.ErrSharesSpent)):
		return WhySpent
	}
	return inboxd.WhyNot(err.Error())
}

// machineWord names the word of nfltr up's inbox for the organisation's machines.
const machineWord = "machine"

func sayMachine(s inboxd.Grants, w inboxd.DoorWord) {
	_ = os.MkdirAll(s.Dir, 0o700) // nosemgrep: incorrect-default-permission -- a directory, owner only. An inbox with no link and no phone has none
	_ = s.Say(machineWord, w)
}

// machineSlow is how long a connection takes at most to come up, or to move to
// another relay replica.
const machineSlow = 3 * time.Second

// watchMachine notes whether a, the agent of that inbox, holds its connection,
// until it ends.
func watchMachine(s inboxd.Grants, a agent.Agent) {
	t := time.NewTicker(linksPoll)
	defer t.Stop()
	since := time.Now() // that it is as it is
	for was := true; ; {
		w := inboxd.DoorWord{Serves: a.Connected()}
		if w.Serves != was {
			was, since = w.Serves, time.Now()
		}
		if !w.Serves && time.Since(since) >= machineSlow {
			w.Lost = inboxd.ErrLinkLost
		}
		var said inboxd.DoorWord // the agent before this one may say its end late
		if inboxd.ReadJSON(s.Path(machineWord, ".served"), &said) != nil || w != said {
			sayMachine(s, w)
		}
		select {
		case <-a.Done():
			sayMachine(s, inboxd.DoorWord{})
			return
		case <-t.C:
		}
	}
}

// reached is whether phones and machines reach the inbox at now, and why not
// ("": it is on its way, or there is no address to serve yet). account: nfltr up
// serves it with this machine's account.
func reached(s inboxd.Grants, now time.Time, account bool) (ok bool, why string) {
	_, _, served := agenthold.Holder("", serveHold)
	if !served && !upRuns() { // an nfltr up from before serveHold serves its doors all the same
		return false, ""
	}
	var words []inboxd.DoorWord
	if d, ok := s.Parked(now); ok {
		if good, _ := s.DevicesAt(d, now); good || !account {
			words = append(words, s.Word(inboxd.ParkedDoor, d))
		}
	}
	if account {
		var m inboxd.DoorWord
		if inboxd.ReadJSON(s.Path(machineWord, ".served"), &m) != nil {
			m.Serves = true // an nfltr up that does not say
		}
		words = append(words, m)
		if d, err := s.Devices(""); err == nil && newDevices(s, now) {
			words = append(words, s.Word(inboxd.DevicesDoor, d))
		}
	}
	ok = len(words) > 0
	for _, w := range words {
		if w.Serves && w.Lost == "" {
			continue
		}
		ok = false
		if said := cmp.Or(w.Lost, w.Error); said != "" && why == "" {
			why = inboxd.WhyNot(said)
		}
	}
	return ok, why
}

// newDevices is whether a good device was paired with this machine's account:
// the door they share is served while one is.
func newDevices(s inboxd.Grants, now time.Time) bool {
	for _, g := range s.All() {
		if g.Holder == inboxd.HolderDevice && g.Over(now) == nil {
			return true
		}
	}
	return false
}

// arrivingFor is how long a transfer that gets no byte still arrives: a sender
// calls it a stall after about as long.
const arrivingFor = 15 * time.Second

func arrivingPath(log string) string { return grantsBeside(log).Path("arriving", "") }

func newArrival(log *inboxLog) *inboxd.Arrival {
	if log == nil {
		return &inboxd.Arrival{}
	}
	return &inboxd.Arrival{Path: arrivingPath(log.path)}
}

// AppArriving is whether files come into this machine's inbox now.
func AppArriving() bool {
	fi, err := os.Stat(arrivingPath(inboxLogPath()))
	return err == nil && time.Since(fi.ModTime()).Abs() < arrivingFor
}

// folderName is dir as people know it: from their home, and in full elsewhere.
func folderName(dir, home, system string) string {
	rel, err := filepath.Rel(home, dir)
	switch {
	case s3.Is(dir) || home == "" || err != nil || !filepath.IsLocal(rel) || rel == ".":
		return shownDir(dir)
	case system == "windows":
		return rel
	}
	return "~" + string(filepath.Separator) + rel
}

func appFolder(dir string) string {
	home, _ := os.UserHomeDir()
	return folderName(dir, home, runtime.GOOS)
}

// unnamedLink is the name of a link that was given none.
const unnamedLink = "link"

// appSender is who sent an arrival, with no id of the grant it came by ("": a
// link with no name).
func appSender(label string) string {
	if id, name, ok := strings.Cut(label, " "); ok && inboxd.IsGrantID(id) {
		label = name
		if name == unnamedLink {
			label = ""
		}
	}
	return label
}
