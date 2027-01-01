// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/adapters/s3"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relay/client/termtext"
)

// Ferryit for computers' window on this machine's inbox:
// what nfltr inbox on, off, link,
// pair, grants and revoke do, for a caller that is no terminal. There is one
// inbox on a machine: nfltr up serves it while it runs, else the app
// (ServeOwnInbox).

// What a machine lacks before its inbox can be switched on (AppInbox.Need).
const (
	NeedOrg    = "org"    // it is in no organisation, or has no nfltr
	NeedDaemon = "daemon" // no nfltr up runs
)

// AppNeed is a refusal for what the machine lacks; nothing was changed.
type AppNeed string

func (n AppNeed) Error() string { return "the inbox needs: " + string(n) }

// ErrAppLinksMany is a refusal: as many links are good as the inbox serves.
var ErrAppLinksMany = errors.New("as many links are good as the inbox serves at once")

// AppInbox is the inbox as the app shows it. It holds no address, link or key.
type AppInbox struct {
	Need     string     `json:"need"`
	Own      bool       `json:"own"` // it is on for this person's own phones alone (OwnInboxOn)
	On       bool       `json:"on"`
	Waiting  bool       `json:"waiting"`  // it is served and its relay is reached: who may send here can
	Why      string     `json:"why"`      // what keeps them out (WhyAway and so on; "": nothing is known to)
	Arriving bool       `json:"arriving"` // files come in now
	Dir      string     `json:"dir"`      // where files land ("": off)
	Folder   string     `json:"folder"`   // Dir as people know it
	Local    bool       `json:"local"`    // Dir is a directory here, not a bucket
	Links    []AppGrant `json:"links"`    // the good ones
	Phones   []AppGrant `json:"phones"`   // the paired devices, computers too
	Ended    []AppGrant `json:"ended"`    // devices whose owner ended the pairing there, until DeviceTold
	Received []AppItem  `json:"received"` // the newest first
}

// AppGrant is one who may send here.
type AppGrant struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Expires int64  `json:"expires"` // Unix seconds
	Kind    string `json:"kind"`    // a device's: phone, computer ("": it did not say)
	Sends   bool   `json:"sends"`   // this machine can send to it (SendToDevice)
	// Keeps is what becomes of files sent to a phone while Ferryit is closed there:
	// KeepsLocked or KeepsCopy at a computer of its person; "": they wait here.
	Keeps string `json:"keeps"`
}

// AppGrant.Keeps (ToDevice.Kept says the same of a send).
const (
	KeepsLocked = "locked"
	KeepsCopy   = "copy" // and then a copy that the computer can open
)

func keepsFor(s inboxd.Grants, g inboxd.Grant, now time.Time) string {
	to, err := s.To(g)
	if err != nil {
		return ""
	}
	all := inboxd.NoticeOf(g.Buffer, g.Device, to.Device.Public().(ed25519.PublicKey), now) //nolint:forcetypeassert // an Ed25519 key's
	switch {
	case len(all) == 0:
		return ""
	case inboxd.Copies(all):
		return KeepsCopy
	}
	return KeepsLocked
}

func appGrant(g inboxd.Grant) AppGrant {
	return AppGrant{ID: g.ID, Name: termtext.Safe(g.Name), Expires: g.Expires, Kind: g.Kind, Sends: g.Back != ""}
}

// AppItem is one transfer that arrived.
type AppItem struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	From  string `json:"from"` // the name of the device, the link or the machine ("": a link with none)
	Bytes int64  `json:"bytes"`
	Time  int64  `json:"time"` // Unix seconds
}

// appItems is how many arrivals the app lists.
const appItems = 50

func appNeed() string {
	if !transportcli.Enrolled() {
		return NeedOrg
	}
	if _, _, up := agenthold.Holder(inboxRelay(), linksHold); !up {
		return NeedDaemon
	}
	return ""
}

// ReadAppInbox is the inbox as it is now.
func ReadAppInbox() (AppInbox, error) {
	dir, now, s := inboxDir(), time.Now(), grantsBeside(inboxLogPath())
	in := AppInbox{Need: appNeed(), On: dir != "", Own: dir != "" && cliconfig.InboxDir() == "", Links: []AppGrant{}, Phones: []AppGrant{}, Ended: []AppGrant{}, Received: []AppItem{}}
	if in.On {
		in.Dir, in.Folder, in.Local = shownDir(dir), appFolder(dir), !s3.Is(dir)
		in.Waiting, in.Why = reached(s, now, in.Need == "")
		if _, parked := s.Parked(now); in.Why == "" && parked && s.IsSpent(now) {
			in.Why = WhySpent
		}
		in.Arriving = AppArriving()
	}
	for _, g := range s.All() {
		if g.Over(now) != nil {
			if g.There {
				in.Ended = append(in.Ended, appGrant(g))
			}
			continue
		}
		a := appGrant(g)
		if g.Holder == inboxd.HolderDevice {
			a.Keeps = keepsFor(s, g, now)
			in.Phones = append(in.Phones, a)
		} else {
			in.Links = append(in.Links, a)
		}
	}
	es, err := readInboxLog(inboxLogPath())
	slices.Reverse(es)
	for _, e := range es {
		if e.Status == "done" && len(in.Received) < appItems {
			in.Received = append(in.Received, AppItem{e.ID, termtext.Safe(e.Name), termtext.Safe(appSender(e.Sender)), e.Bytes, e.Time.Unix()})
		}
	}
	return in, err
}

// AppInboxOn switches the inbox on, into where it was when it was last switched
// off (nfltr inbox on keeps to that too), else dir. One that is on keeps the
// directory it has. It installs no service: the app is not nfltr.
func AppInboxOn(dir string) error {
	if need := appNeed(); need != "" {
		return AppNeed(need)
	}
	cfg := cliconfig.LoadConfig()
	if cfg.Inbox != "" {
		return nil
	}
	name, err := orgName("", false)
	if err != nil {
		return err
	}
	if err := inboxAgentFree(name); err != nil {
		return err
	}
	if own := inboxDir(); own != "" { // the person's own phones' inbox becomes this machine's
		dir = own
	} else if dir, err = lastInbox(dir); err != nil {
		return err
	}
	cfg.Inbox = dir
	return cliconfig.SaveConfig(cfg)
}

// lastInbox is where the inbox was when it was last switched off, else dir: it
// takes files when this returns.
func lastInbox(dir string) (string, error) {
	dir = cmp.Or(cliconfig.LoadConfig().InboxWas, dir)
	if s3.Is(dir) {
		return dir, tryBucket(dir, io.Discard)
	}
	return dir, os.MkdirAll(dir, 0o700) // nosemgrep: incorrect-default-permission -- a directory, owner only
}

// AppInboxOff switches it off, whichever switched it on: nothing more is taken
// within seconds. The paired phones stay paired.
func AppInboxOff() error {
	if err := ownInboxOff(); err != nil {
		return err
	}
	cfg := cliconfig.LoadConfig()
	if cfg.Inbox == "" {
		return nil
	}
	cfg.InboxOff()
	return cliconfig.SaveConfig(cfg)
}

// AppLink is a new link: the one time that the app is told it.
type AppLink struct {
	AppGrant
	Link    string `json:"link"`
	Browser bool   `json:"browser"` // a browser opens it (connectcli.PageReaches)
}

// NewAppLink is nfltr inbox link with its usual limits.
func NewAppLink() (AppLink, error) {
	if need := appNeed(); need != "" {
		return AppLink{}, AppNeed(need)
	}
	g := newGrant(inboxd.HolderLink)
	g.Name, g.Expires = unnamedLink, time.Now().Add(inboxd.GrantLinkLife).Unix()
	g, link, relay, err := newLink(g)
	if errors.As(err, new(errLinksMany)) {
		return AppLink{}, ErrAppLinksMany
	}
	if err != nil {
		return AppLink{}, err
	}
	return AppLink{appGrant(g), link, connectcli.PageReaches(relay)}, nil
}

// EndAppGrant is nfltr inbox revoke of a link or a paired device.
func EndAppGrant(id string) error {
	_, _, err := grantsBeside(inboxLogPath()).Revoke(id, time.Now())
	return err
}

// DeviceTold takes a device out of AppInbox.Ended.
func DeviceTold(id string) error { return grantsBeside(inboxLogPath()).Told(id) }

// AppPairing is nfltr inbox pair with its usual limits, in the steps of a
// window: QR, then Asked, then Enter, each waiting for the one before it.
type AppPairing struct {
	cancel context.CancelFunc
	qr     chan string
	asked  chan struct{} // closed once a device read the QR; device and me are set
	enter  chan struct{}
	pair   func(ctx context.Context, g inboxd.Grant, show func(string), enter func(ctx context.Context, device, me string) (bool, error)) (inboxd.Grant, error)
	done   chan struct{} // closed at the end; g and err are set

	device, me string
	g          inboxd.Grant
	err        error
	once       sync.Once
}

// ErrAppNotAsked is an Enter before any device read the QR: no answer to
// whoever reads it next.
var ErrAppNotAsked = errors.New("no device has read the QR yet")

// PairApp begins a pairing. Cancel ends it, with nothing paired.
func PairApp() *AppPairing {
	return pairApp(func(ctx context.Context, g inboxd.Grant, show func(string), enter func(ctx context.Context, device, me string) (bool, error)) (inboxd.Grant, error) {
		if need := appNeed(); need != "" {
			return g, AppNeed(need)
		}
		if err := inboxServed(); err != nil {
			return g, err
		}
		g, _, err := pairDevice(ctx, g, true, showQR(show), enter)
		return g, err
	})
}

func showQR(show func(string)) func(inboxgrant.QR) error {
	return func(q inboxgrant.QR) error { show(q.URL()); return nil }
}

func pairApp(pair func(ctx context.Context, g inboxd.Grant, show func(string), enter func(ctx context.Context, device, me string) (bool, error)) (inboxd.Grant, error)) *AppPairing {
	ctx, cancel := context.WithCancel(context.Background())
	p := &AppPairing{cancel: cancel, pair: pair, qr: make(chan string, 1), asked: make(chan struct{}), enter: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(p.done)
		defer cancel()
		p.g, p.err = p.run(ctx)
	}()
	return p
}

func (p *AppPairing) run(ctx context.Context) (inboxd.Grant, error) {
	g := newGrant(inboxd.HolderDevice)
	g.Name, g.Expires = "device", time.Now().Add(inboxd.GrantDevLife).Unix()
	return p.pair(ctx, g,
		func(q string) { p.qr <- q },
		func(ctx context.Context, device, me string) (bool, error) {
			p.device, p.me = termtext.Safe(device), me
			close(p.asked)
			select {
			case <-p.enter:
				return true, nil
			case <-ctx.Done():
				return false, nil
			}
		})
}

// QR waits for the text of the QR (of PairCode, the code), a secret.
func (p *AppPairing) QR() (string, error) {
	select {
	case q := <-p.qr:
		return q, nil
	case <-p.done:
		return "", p.err
	}
}

// Asked waits until a device read the QR: its name for itself, and this
// machine's, which it shows its person.
func (p *AppPairing) Asked() (device, me string, err error) {
	select {
	case <-p.asked:
		return p.device, p.me, nil
	case <-p.done:
		return "", "", p.err
	}
}

// Enter is the person's word that their own device says to confirm here; it
// returns once the device is paired, or why it is not.
func (p *AppPairing) Enter() (AppGrant, error) {
	select {
	case <-p.asked:
	default:
		return AppGrant{}, ErrAppNotAsked
	}
	p.once.Do(func() { close(p.enter) })
	<-p.done
	return appGrant(p.g), p.err
}

// Cancel ends the pairing and returns once it has ended.
func (p *AppPairing) Cancel() { p.cancel(); <-p.done }

// AppItemPaths are the files and folders of an arrival that are still where
// it put them, for a file manager to show; none: the inbox's directory is all
// there is to show.
func AppItemPaths(id int) (paths []string) {
	var it item
	if itemsBeside(inboxLogPath()).read(id, ".json", &it) != nil || it.Dir == "" || s3.Is(it.Dir) {
		return nil
	}
	for _, e := range it.Entries {
		top, _, _ := strings.Cut(e.Path, "/")
		p := filepath.Join(it.Dir, top)
		if !filepath.IsLocal(top) {
			continue
		}
		if _, err := os.Lstat(p); err == nil && !slices.Contains(paths, p) {
			paths = append(paths, p)
		}
	}
	return paths
}

// AppInboxDir is the inbox's own directory ("": off, or in a bucket).
func AppInboxDir() string {
	if dir := inboxDir(); !s3.Is(dir) {
		return dir
	}
	return ""
}
