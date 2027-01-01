// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// A person reads folders from their home, and never the id of a grant.
func TestAppInboxNames(t *testing.T) {
	t.Parallel()
	sep := string(filepath.Separator)
	home := filepath.Join(sep, "Users", "anna")
	inHome := filepath.Join(home, "Downloads", "Ferryit")
	for _, c := range []struct{ dir, home, system, want string }{
		{inHome, home, "darwin", "~" + sep + filepath.Join("Downloads", "Ferryit")},
		{inHome, home, "linux", "~" + sep + filepath.Join("Downloads", "Ferryit")},
		{inHome, home, "windows", filepath.Join("Downloads", "Ferryit")},
		{filepath.Join(sep, "srv", "in"), home, "linux", filepath.Join(sep, "srv", "in")},
		{home + "2", home, "linux", home + "2"}, // beside it, not in it
		{home, home, "linux", home},
		{inHome, "", "linux", inHome},
		{"s3://bucket/in", home, "linux", shownDir("s3://bucket/in")},
	} {
		if got := folderName(c.dir, c.home, c.system); got != c.want {
			t.Errorf("%s of %s on %s is %q, want %q", c.dir, c.home, c.system, got, c.want)
		}
	}
	for label, want := range map[string]string{
		"g1 Lab phone": "Lab phone", "g12 link": "", "g3 Support": "Support",
		"web-1": "web-1", "g1": "g1", "gate 4": "gate 4", "g01 x": "g01 x", "link": "link",
	} {
		if got := appSender(label); got != want {
			t.Errorf("%q is from %q, want %q", label, got, want)
		}
	}
}

// Every word the engine passes on has its why, and one it does not know is the
// relay away: the person looks at the connection, and nothing is called final.
func TestAppInboxWords(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]string{
		errors.New("nfltr: the relay refused the agent: limit_exceeded: your network keeps its most addresses with no account (3)"): WhyMany,
		errors.New("this relay keeps its most addresses with no account now"):                                                       WhyFull,
		errors.New("too many new addresses with no account from your network"):                                                      WhyFull,
		errors.New("the relay refused the agent: this relay serves no agent without an account"):                                    WhyNotServed,
		errors.New("the relay refused the agent: something new"):                                                                    WhyNotServed,
		errors.New("dial tcp: connect: network is unreachable"):                                                                     WhyAway,
		errors.New("a text of another day"):                                                                                         WhyAway,
		anoncli.ErrSharesBusy{Err: anonshare.ErrBudget}:                                                                             WhyFull,
		anoncli.ErrSharesSpent{Err: anonshare.ErrPaused, Day: true}:                                                                 WhySpent,
	} {
		if got := whyNoPair(err); got != want {
			t.Errorf("%v is %q, want %q", err, got, want)
		}
	}
}

// stateLab is an inbox served by this process.
func stateLab(t *testing.T, account bool) inboxd.Grants {
	t.Helper()
	inboxMachine(t, false)
	holds := map[string]string{"": serveHold}
	if account {
		holds[inboxRelay()] = linksHold
	}
	for relay, name := range holds {
		release, err := agenthold.Hold(relay, name, false)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(release)
	}
	return grantsBeside(inboxLogPath())
}

// address is its phones' address.
func doorAddress(s inboxd.Grants, t *testing.T) inboxd.Door {
	t.Helper()
	d, _, err := s.Park("relay.test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func wantsWord(s inboxd.Grants, t *testing.T, account, ok bool, why, when string) {
	t.Helper()
	if gotOK, got := reached(s, time.Now(), account); gotOK != ok || got != why {
		t.Errorf("%s: waiting %v, why %q; want %v, %q", when, gotOK, got, ok, why)
	}
}

// The word of a door follows its connection: gone is away at once, a redial's
// refusal says more, a move to another replica is nothing, and what a listener
// says after its door ended is of no door.
func TestAppInboxLinkWord(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	s := stateLab(t, false)
	d := doorAddress(s, t)
	link := &inboxd.DoorLink{Say: func(w inboxd.DoorWord) error { return s.Say(inboxd.ParkedDoor, w) }, W: inboxd.DoorWord{Address: d.Address}}
	ev := func(reason, err string) {
		link.Event(nfnet.Event{Kind: "agent", Reason: reason, Err: &nfnet.Error{Message: err}})
	}
	wantsWord(s, t, false, false, "", "before the relay's yes")
	ev("connected", "")
	wantsWord(s, t, false, false, "", "connected, not served yet")
	if err := link.Serves(); err != nil {
		t.Fatal(err)
	}
	wantsWord(s, t, false, true, "", "served")
	ev("connected", "")
	ev("reconnecting", "")
	wantsWord(s, t, false, true, "", "moved to another replica")
	link.Event(nfnet.Event{Kind: "path", Reason: "reconnecting"})
	wantsWord(s, t, false, true, "", "another event")
	ev("reconnecting", "")
	wantsWord(s, t, false, false, WhyAway, "the connection ended")
	ev("redial", "the relay refused the agent: your network keeps its most addresses with no account (3)")
	wantsWord(s, t, false, false, WhyMany, "refused as it comes again")
	ev("redial", "connection refused")
	wantsWord(s, t, false, false, WhyAway, "the relay away again")
	ev("connected", "")
	wantsWord(s, t, false, true, "", "back")
	link.End()
	s.Unsaid()
	ev("reconnecting", "")
	wantsWord(s, t, false, false, "", "ended")
}

// A process that was killed leaves its words behind. Nobody serves the inbox
// then, whatever they say, and the next server says its own.
func TestAppInboxAfterAKill(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	inboxMachine(t, false)
	s := grantsBeside(inboxLogPath())
	d := doorAddress(s, t)
	if err := s.Say(inboxd.ParkedDoor, inboxd.DoorWord{Address: d.Address, Serves: true}); err != nil {
		t.Fatal(err)
	}
	wantsWord(s, t, false, false, "", "no process serves it")
	release, err := agenthold.Hold("", serveHold, false)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	wantsWord(s, t, false, true, "", "a server says so") // the test's own check: the word is one that counts
	s.Unsaid()
	wantsWord(s, t, false, false, "", "the next server started")
}

// connected is an agent whose connection the test sets.
type connected struct {
	agent.Agent
	on   atomic.Bool
	done chan struct{}
}

func (c *connected) Connected() bool       { return c.on.Load() }
func (c *connected) Done() <-chan struct{} { return c.done }

// With an account, nfltr up holds two ways in: the organisation's machines and
// the phones. On is said while every one there is, is open.
func TestAppInboxOfNfltrUp(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	s := stateLab(t, true)
	synctest.Test(t, func(t *testing.T) {
		pass := func() { time.Sleep(linksPoll); synctest.Wait() } //realclock: the bubble's clock
		wantsWord(s, t, true, true, "", "an nfltr up that does not say")
		a := &connected{done: make(chan struct{})}
		go watchMachine(s, a)
		synctest.Wait()
		wantsWord(s, t, true, false, "", "it has no connection")
		a.on.Store(true)
		pass()
		wantsWord(s, t, true, true, "", "connected")
		a.on.Store(false)
		pass()
		wantsWord(s, t, true, false, "", "just lost")
		time.Sleep(machineSlow) //realclock: the bubble's clock
		pass()
		wantsWord(s, t, true, false, WhyAway, "lost for a while")
		a.on.Store(true)
		pass()

		d := doorAddress(s, t)
		wantsWord(s, t, true, true, "", "a phone's address, and no phone paired")
		phone := newGrant(inboxd.HolderDevice)
		phone.Name, phone.Device, phone.Expires = "Anna's phone", make([]byte, ed25519.PublicKeySize), time.Now().Add(time.Hour).Unix()
		if _, err := s.Make(phone, time.Now()); err != nil {
			t.Fatal(err)
		}
		wantsWord(s, t, true, false, "", "the phone's address is not served yet")
		must(t, s.Say(inboxd.ParkedDoor, inboxd.DoorWord{Address: d.Address, Serves: true}))
		wantsWord(s, t, true, true, "", "both")
		must(t, s.Say(inboxd.ParkedDoor, inboxd.DoorWord{Address: d.Address, Error: "your network keeps its most addresses with no account (3)"}))
		wantsWord(s, t, true, false, WhyMany, "the phone's is refused")
		close(a.done)
		synctest.Wait()
	})
}

// A file arrives from the moment it was admitted until it landed or its receive
// ended, with two at once until the last; one whose process was killed, or whose
// sender is silent, is not said for long.
func TestAppInboxArrivals(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	inboxMachine(t, false)
	log := &inboxLog{path: inboxLogPath()}
	synctest.Test(t, func(t *testing.T) {
		want := func(on bool, when string) {
			t.Helper()
			if got := AppArriving(); got != on {
				t.Errorf("%s: arriving %v", when, got)
			}
		}
		a, b := newArrival(log), newArrival(log)
		a.Bytes()
		want(false, "an offer that was not admitted")
		a.Begin()
		want(true, "admitted")
		for range 100 {
			time.Sleep(time.Second) //realclock: the bubble's clock
			a.Bytes()
		}
		want(true, "a long one")
		b.Begin()
		b.Begin()
		a.End()
		a.End()
		want(true, "one of two landed")
		time.Sleep(arrivingFor) //realclock: the bubble's clock
		want(false, "its sender is silent")
		b.Bytes()
		want(true, "its sender is back")
		b.End()
		want(false, "both landed")
		b.Bytes()
		want(false, "bytes after the end")

		newArrival(log).Begin() // and the process is killed
		want(true, "just killed")
		time.Sleep(arrivingFor) //realclock: the bubble's clock
		want(false, "killed for a while")
		c := newArrival(nil)
		c.Begin()
		c.Bytes()
		c.End()
	})
	if fi, err := os.Stat(arrivingPath(log.path)); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("the note of a killed one: %v, %v", fi, err)
	}
}

// The day's limit holds as long as it takes to fill up again, a day at most, and
// a relay that takes one again ends it.
func TestAppInboxSpentFor(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	inboxMachine(t, false)
	s, day := grantsBeside(inboxLogPath()), anonshare.DefaultLimits.DayBytes
	now := time.Now()
	for n, want := range map[int64]time.Duration{1: time.Minute, day / 4: 6 * time.Hour, day: 24 * time.Hour, 9 * day: 24 * time.Hour} {
		if err := os.MkdirAll(s.Dir, 0o700); err != nil {
			t.Fatal(err)
		}
		s.SpentNow(n, now)
		if !s.IsSpent(now.Add(want-2*time.Second)) || s.IsSpent(now.Add(want+2*time.Second)) {
			t.Errorf("%d bytes: not spent for %v", n, want)
		}
	}
	s.NotSpent()
	if s.IsSpent(now) {
		t.Error("the relay took one again, and it is still used up")
	}
}
