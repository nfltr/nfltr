// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"os"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// A person's own phones and this machine's inbox, with no account:
// on (off is
// AppInboxOff), a pairing, and who serves it. There is
// one inbox on a machine and one server of it at a time: nfltr up while it
// runs, else the app (send/spec/OwnInbox.tla OneServer, UpServes). No command of
// nfltr uses these yet.

const (
	// upHold is held by an nfltr up for as long as it runs, whatever its relay.
	upHold = "inbox.up"
	// serveHold is held by the process that serves the inbox's grants.
	serveHold = "inbox.serve"
)

// upRuns is whether an nfltr up runs here, one from before upHold too.
func upRuns() bool {
	for relay, name := range map[string]string{"": upHold, inboxRelay(): linksHold} {
		if _, _, up := agenthold.Holder(relay, name); up {
			return true
		}
	}
	return false
}

// serveGrants serves the inbox's grants until ctx ends, while no other process
// here does and left says no: then it ends its sessions and gives the inbox up,
// to take it again once left says no. listen: with this machine's account (nil:
// it has none).
//
// The Plus passes that ctx has pay for a share that a paired device of this
// person's asks for with none of its own (inboxd GrantServer.shareFor).
func serveGrants(ctx context.Context, every time.Duration, left func() bool, listen func(context.Context, *nf1.Listener, int64) (inboxd.LinkListener, error)) {
	s := grantsBeside(inboxLogPath())
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if !left() {
			if release, err := agenthold.Hold("", serveHold, false); err == nil {
				sctx, stop := context.WithCancel(ctx)
				done := make(chan struct{})
				go func() {
					defer close(done)
					(&inboxd.GrantServer{S: s, Log: newInboxLog(), Listen: listen, Parked: anonParked, Inbox: inboxDir, Every: every, Kind: inboxgrant.KindComputer, Waiting: &inboxd.Waiting{S: s}}).Run(sctx)
				}()
				asked := make(chan struct{})
				go func() { defer close(asked); AskDevices(sctx) }()
				for sctx.Err() == nil && !left() {
					select {
					case <-ctx.Done():
					case <-t.C:
					}
				}
				stop()
				<-done
				<-asked
				release()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ServeOwnInbox serves this machine's inbox to its person's own phones until ctx
// ends, as long as no nfltr up runs here, which serves it itself: the app runs
// it for as long as it does. A transfer that is cut by the change goes on.
func ServeOwnInbox(ctx context.Context) { serveGrants(ctx, linksPoll, upRuns, nil) }

// ownInbox is the setting of an inbox for this person's own phones. It is no
// setting of nfltr's configuration, where nfltr up takes one for the inbox of a
// machine in an organisation.
type ownInbox struct {
	Dir string `json:"dir"`
}

func ownInboxPath() string { return grantsBeside(inboxLogPath()).Path(inboxd.ParkedDoor, ".inbox") }

// inboxDir is where files land: the inbox of nfltr inbox on, or of OwnInboxOn;
// "": both are off.
func inboxDir() string {
	var own ownInbox
	_ = inboxd.ReadJSON(ownInboxPath(), &own)
	return cmp.Or(cliconfig.InboxDir(), own.Dir)
}

// OwnInboxOn switches the inbox on for this person's own phones, into dir. It
// needs no account and no nfltr up. One that is on keeps the directory it has.
func OwnInboxOn(dir string) error {
	if inboxDir() != "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory, owner only
		return err
	}
	s := grantsBeside(inboxLogPath())
	unlock, err := s.Lock("grants")
	if err != nil {
		return err
	}
	defer unlock()
	return s.Write(ownInboxPath(), ownInbox{Dir: dir})
}

// ownInboxOff is AppInboxOff's part of it.
func ownInboxOff() error {
	if err := os.Remove(ownInboxPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// ForPhones is the inbox's switch for files that it keeps for its person's phones
// while Ferryit is closed there.
func ForPhones() inboxd.ForPhones { return grantsBeside(inboxLogPath()).ForPhones() }

// SetForPhones sets it. The phones learn of it when they next ask; what waits
// stays. inboxd.ErrPhoneDays is a refusal.
func SetForPhones(f inboxd.ForPhones) error { return grantsBeside(inboxLogPath()).SetForPhones(f) }

// WaitsForPhones is what waits for each phone now.
func WaitsForPhones() []inboxd.WaitingFor {
	return grantsBeside(inboxLogPath()).Waits(time.Now())
}

// PhonesCovered are the names of the phones that ForPhones is for: each that is
// paired with the inbox now.
func PhonesCovered() (names []string) {
	now := time.Now()
	for _, g := range grantsBeside(inboxLogPath()).All() {
		if g.Holder == inboxd.HolderDevice && g.Kind == inboxgrant.KindPhone && g.Over(now) == nil {
			names = append(names, g.Name)
		}
	}
	return names
}

// AccountDevices are the names of the paired devices that know this machine by
// its account's address, which is served only while it is signed in; the others
// know the one that the app serves too. A device that this machine cannot send
// to has no note of which it knows: it counts where both addresses are.
func AccountDevices() []string {
	s, now, names := grantsBeside(inboxLogPath()), time.Now(), []string{}
	if d, err := s.Devices(""); err != nil || d.Address == "" {
		return names
	}
	for _, g := range s.All() {
		if g.Holder == inboxd.HolderDevice && g.Over(now) == nil && g.Door != inboxd.ParkedDoor {
			names = append(names, termtext.Safe(g.Name))
		}
	}
	return names
}

// NoRoomForPhones is whether nothing more is taken for phones, because less than
// inboxd.PhonesFloor is free on the disk. Nothing is deleted to make room.
func NoRoomForPhones() bool { return grantsBeside(inboxLogPath()).NoRoomForPhones() }

// ErrOwnInboxOff is a pairing while the inbox is off.
var ErrOwnInboxOff = errors.New("the inbox is off")

// PairOwn begins a pairing of this person's own phone, with no account: the
// phone reads the same QR and cannot tell. ServeOwnInbox, or nfltr up, runs.
func PairOwn() *AppPairing {
	return pairApp(func(ctx context.Context, g inboxd.Grant, show func(string), enter func(ctx context.Context, device, me string) (bool, error)) (inboxd.Grant, error) {
		if inboxDir() == "" {
			return g, ErrOwnInboxOff
		}
		s := grantsBeside(inboxLogPath())
		d, err := parkServed(s, ctx, ownRelay)
		if err != nil {
			return g, &AppWhy{inboxd.WhyNot(err.Error()), err}
		}
		return pairAt(s, ctx, g, true, machineName(), d, inboxd.ParkedDoor, func(ctx context.Context) (anonshare.Opened, string, error) {
			o, relay, err := openOwnPair(ctx)
			if err != nil {
				err = &AppWhy{whyNoPair(err), err}
			}
			return o, relay, err
		}, showQR(show), enter)
	})
}

// anonParked is the relay's side with no credential, of a relay of one's own
// with its pin.
var anonParked = inboxd.ParkedAnon(pinOwnRelay)

func pinOwnRelay() error {
	if os.Getenv(relaytrust.PinEnv) == "" {
		return nil
	}
	return pinShareRelay()
}

// ownRelay picks the relay of a machine with no account (a test's own).
var ownRelay = anoncli.InboxRelay

// openOwnPair opens its pairing's session (a test's own).
var openOwnPair = func(ctx context.Context) (anonshare.Opened, string, error) { return anoncli.OpenPair(ctx) }

// parkServed is the address for the next device, once its relay serves it. A
// good device's address stays where it is.
func parkServed(s inboxd.Grants, ctx context.Context, pick func(ctx context.Context, tried map[string]bool) (string, bool)) (inboxd.Door, error) {
	first := ""
	if d, ok := s.Parked(time.Now()); ok {
		if l, err := d.Listener(); err == nil {
			first = l.Address().Relay
		}
	}
	return s.ParkServed(ctx, first, pick, func(relay string) (inboxd.Door, bool, error) { return s.Park(relay, time.Now()) })
}
