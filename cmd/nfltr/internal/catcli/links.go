// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/xfer"
)

// linkServer serves the live links of s while nfltr up runs
// (send/spec/InboxLink.tla): one listener each,
// so that a new link, or one's end, never touches another's downloads.
type linkServer struct {
	s      items
	listen func(ctx context.Context, l *nf1.Listener, relayCap int64) (inboxd.LinkListener, error)
	every  time.Duration // how often the links are read
}

const (
	linksPoll    = time.Second
	linkReread   = 10 * time.Second // before files that could not be read are tried again
	linkSessions = 16               // of one link at once, as nfltr-send send's
)

// errLinkGone is a link that is not served any more: its downloads under way
// are cut. errLinkSaid lets them finish.
var (
	errLinkGone = errors.New("the link is not served here any more")
	errLinkSaid = errors.New("the link was over long ago")
)

// linkEndings are the refusals of a link that is over, by its state.
var linkEndings = map[string]*xfer.Refusal{
	linkEnded:   {Word: "revoked", Message: "this link was ended by the owner of the machine: ask who gave it to you for a new one"},
	linkExpired: {Word: "expired", Message: "this link has expired: ask who gave it to you for a new one"},
	linkUsedUp:  {Word: "used_up", Message: "all downloads of this link are used: ask who gave it to you for a new one"},
}

// say is why link l of item id gives nothing now, as its file has it: nil,
// it gives. The file is read for each session, so a link that ended a moment
// ago gives nothing more (InboxLink.tla open-unchecked, word-unread).
func (v linkServer) say(id int, l itemLink) *xfer.Refusal {
	now, state, _ := v.s.link(id, time.Now())
	switch {
	case !now.Made.Equal(l.Made): // its item has gone, or has another link
		return linkEndings[linkEnded]
	case state == linkUsedUp && l.Once:
		return refuseClaimed
	}
	return linkEndings[state]
}

// run answers at each link until ctx ends, and returns once each listener
// is closed: with the files while it is live, with why it is over after that
// (items.answered), or its holder would take it for a machine that is off
// (InboxLink.tla end-forgets).
func (v linkServer) run(ctx context.Context) {
	type serving struct {
		made time.Time
		over bool   // seen so
		cut  func() // its downloads under way
		stop context.CancelCauseFunc
		done chan struct{}
	}
	running, retry := map[int]*serving{}, map[int]time.Time{}
	var all sync.WaitGroup
	defer all.Wait()
	t := time.NewTicker(v.every)
	defer t.Stop()
	for {
		now := time.Now()
		links := v.s.answered(now)
		for id, r := range running {
			select {
			case <-r.done:
				delete(running, id)
				retry[id] = now.Add(inboxd.LinkRetry)
				continue
			default:
			}
			l, ok := links[id]
			_, state, _ := v.s.link(id, now)
			switch {
			case !ok || !l.Made.Equal(r.made):
				why := errLinkGone
				if r.over { // its time or its downloads were up: what is under way may finish
					why = errLinkSaid
				}
				r.stop(why)
				delete(running, id)
				delete(retry, id)
			case state == linkEnded:
				r.cut()
			case state != linkLive:
				r.over = true
			}
		}
		for id, l := range links {
			if _, ok := running[id]; ok || now.Before(retry[id]) {
				continue
			}
			lctx, stop := context.WithCancelCause(ctx)
			cctx, cut := context.WithCancel(ctx)
			r := &serving{made: l.Made, cut: cut, stop: stop, done: make(chan struct{})}
			running[id] = r
			all.Go(func() {
				defer close(r.done)
				defer cut()
				defer stop(nil)
				if err := v.serve(ctx, lctx, cctx, id, l); err != nil && lctx.Err() == nil {
					if v.say(id, l) != nil || v.s.word(id, l).Error == err.Error() { // over, or said already: the relay may be away for days
						return
					}
					slog.Default().Warn("inbox: a link is not served", "item", id, "err", err)
					_ = v.s.note(id, itemNote{At: time.Now().UTC(), Link: l.Made.UnixNano(), Error: err.Error()})
				}
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// serve answers at item id's link l until ctx ends; up is nfltr up's life,
// cut ends the downloads under way.
func (v linkServer) serve(up, ctx, cut context.Context, id int, l itemLink) error {
	nl, err := l.listener()
	if err != nil {
		return err
	}
	over := v.say(id, l) != nil // it is over already: no file is read
	var it item
	if err := v.s.read(id, ".json", &it); err != nil && !over {
		return err
	}
	ln, err := v.listen(ctx, nl, max(4<<30, 3*it.bytes()))
	if err != nil {
		return err
	}
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(closed)
		if context.Cause(ctx) == errLinkSaid { //nolint:errorlint // our own sentinel, never wrapped
			_ = ln.Shutdown(up)
			return
		}
		_ = ln.Close()
	})
	defer func() {
		if stop() {
			_ = ln.Close()
			return
		}
		<-closed
	}()
	if !over {
		if err := v.s.note(id, itemNote{At: time.Now().UTC(), Link: l.Made.UnixNano(), Serves: true}); err != nil {
			return err
		}
	}
	// The files are read (their hashes) beside the first sessions, which wait.
	// Where they cannot be read now, sessions are told, and it is tried again.
	var src *xfer.Source
	var bad error
	var mu sync.Mutex
	left := false // serve is over: a read that ends later says nothing, or the link would seem served
	defer func() { mu.Lock(); left = true; mu.Unlock() }()
	offer := func() (*xfer.Source, error) { mu.Lock(); defer mu.Unlock(); return src, bad }
	ready := make(chan struct{})
	go func() {
		first := sync.OnceFunc(func() { close(ready) })
		defer first()
		for !over {
			s, err := it.source(v.s.dir)
			if err == nil {
				s.Manifest.From, s.Manifest.Once = l.From, l.Once
			}
			mu.Lock()
			src, bad = s, err
			if !left {
				v.told(id, l, err)
			}
			mu.Unlock()
			first()
			if !errors.Is(err, xfer.ErrUnread) {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(linkReread):
			}
		}
	}()
	var open sync.WaitGroup
	defer open.Wait()
	slots := make(chan struct{}, linkSessions)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if why := v.say(id, l); why != nil {
			open.Go(func() { refuseLink(c, why) })
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			open.Go(func() { refuseLink(c, refuseBusy) })
			continue
		}
		open.Go(func() {
			defer func() { <-slots }()
			defer c.Close() //nolint:errcheck
			defer context.AfterFunc(cut, func() { cutLink(c) })()
			select {
			case <-ready:
			case <-ctx.Done():
				return
			}
			if why := v.say(id, l); why != nil { // it ended while the files were read
				refuseLink(c, why)
				return
			}
			src, bad := offer()
			switch {
			case errors.Is(bad, xfer.ErrUnread):
				refuseLink(c, refuseUnread)
				return
			case bad != nil || src == nil:
				refuseLink(c, refuseChanged)
				return
			}
			var o xfer.Serving
			if l.Once {
				o.Asking = func(claim string) *xfer.Refusal {
					if why := v.say(id, l); why != nil { // it ended while its receiver decided
						return why
					}
					return v.s.claim(id, l, claim, time.Now())
				}
			}
			a, _, err := src.ServeWith(c, o)
			if errors.Is(err, xfer.ErrUnread) || err == nil {
				v.told(id, l, err)
			}
			if err == nil && a.OK && !a.Part {
				_ = c.Close() // the receiver has its last word before the count may end the link
				_ = v.s.note(id, itemNote{At: time.Now().UTC(), Link: l.Made.UnixNano(), Download: true})
			}
		})
	}
}

// told notes for the owner that link l of item id cannot give its files now
// (err is xfer.ErrUnread), or that it can again: once each.
func (v linkServer) told(id int, l itemLink, err error) {
	n := itemNote{At: time.Now().UTC(), Link: l.Made.UnixNano(), Serves: true}
	if errors.Is(err, xfer.ErrUnread) {
		n.Serves, n.Error = false, err.Error()
	}
	tellMu.Lock()
	defer tellMu.Unlock()
	if v.s.word(id, l).Error == n.Error {
		return
	}
	if err := v.s.note(id, n); err != nil {
		slog.Default().Warn("inbox: what became of a link is not noted", "item", id, "err", err)
	}
}

// tellMu: a link's sessions end at the same time.
var tellMu sync.Mutex

var (
	refuseUnread  = &xfer.Refusal{Word: xfer.RefusedUnread, Message: "the machine that serves this link cannot read its files at the moment. The link stays good: try again in some minutes"}
	refuseBusy    = &xfer.Refusal{Word: "busy", Message: fmt.Sprintf("this link has %d sessions open already: try again later", linkSessions)}
	refuseChanged = &xfer.Refusal{Word: "changed", Message: "the machine that serves this link does not have the files as they were any more: ask who gave you the link to send them again"}
)

// cutLink ends session c as failed: its receiver opens another, and is told.
func cutLink(c net.Conn) {
	if r, ok := c.(interface{ Reset() error }); ok {
		_ = r.Reset()
		return
	}
	_ = c.Close()
}

// refuseLink answers c with why and ends it.
func refuseLink(c net.Conn, why *xfer.Refusal) {
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_ = xfer.RefuseWith(c, why)
	_ = c.Close()
}

// linksHold is the name of the lock of the process that serves this
// machine's links: no agent's (a dot is in no agent's name).
const linksHold = "inbox.links"

func init() { upcli.InboxLinks = serveLinks }

// serveLinks is nfltr up's part: it serves the links until ctx ends, or
// waits while another nfltr up on this machine does.
func serveLinks(ctx context.Context) {
	var others sync.WaitGroup
	defer others.Wait()
	others.Go(func() { // another nfltr up says it for this one until it ends
		if release := holdWhenFree(ctx, "", upHold, linksPoll); release != nil {
			<-ctx.Done()
			release()
		}
	})
	release := holdWhenFree(ctx, inboxRelay(), linksHold, 5*time.Second)
	if release == nil {
		return
	}
	defer release()
	others.Go(func() { tendBuckets(ctx, itemsBeside(inboxLogPath()).dir) })
	others.Go(func() {
		serveGrants(anoncli.WithFilePasses(ctx, anoncli.PassFile()), linksPoll, func() bool { return false }, listenLink)
	})
	others.Go(func() { codeServer{s: itemsBeside(inboxLogPath()), open: Codes, every: linksPoll}.run(ctx) })
	linkServer{s: itemsBeside(inboxLogPath()), listen: listenLink, every: linksPoll}.run(ctx)
}

// holdWhenFree takes the lock once no other process has it, asking each every;
// nil: ctx ended first.
func holdWhenFree(ctx context.Context, relay, name string, every time.Duration) (release func()) {
	for {
		if release, err := agenthold.Hold(relay, name, false); err == nil {
			return release
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(every):
		}
	}
}

// linkRelay is the relay links are served at, the inbox's: the host an
// address names, and the config of its agent.
func linkRelay() (string, nfnet.Config, error) {
	tc, err := tunnelcli.ParseHTTPArgs([]string{"--agent=inbox-links", "--health-addr=127.0.0.1:0", "--no-share", "--server=" + inboxRelay()}, io.Discard)
	if err != nil {
		return "", nfnet.Config{}, err
	}
	relay, err := upcli.AddressRelay(tc)
	if err != nil {
		return "", nfnet.Config{}, err
	}
	at := relay
	if _, _, err := net.SplitHostPort(at); err != nil {
		at = net.JoinHostPort(at, "443")
	}
	cfg := transportcli.DialConfig(at, tc.TLS, "", nil, nil)
	cfg.Relay, cfg.AgentRelay = relay, tc.Server
	return relay, cfg, nil
}

// linkHost is the host this machine's links name (a test's own).
var linkHost = func() (string, error) { r, _, err := linkRelay(); return r, err }

// LinkBrowserDirect makes a link's direct path to a browser page (stun: its
// STUN server); nil: such a download stays on the relay.
var LinkBrowserDirect func(stun string) agent.BrowserDirect

// linkOptions is how a link is served: as a share is, direct where the two
// can, the machine's relay answering STUN for a page.
func linkOptions(l *nf1.Listener, stun string, relayCap int64) nfnet.ListenOptions {
	o := nfnet.ListenOptions{Address: l, Direct: nfnet.DirectOn, RelayCap: &relayCap}
	if LinkBrowserDirect != nil {
		o.BrowserDirect = LinkBrowserDirect(stun)
	}
	return o
}

func listenLink(ctx context.Context, l *nf1.Listener, relayCap int64) (inboxd.LinkListener, error) {
	_, cfg, err := linkRelay()
	if err != nil {
		return nil, err
	}
	if cfg.ClientCert == nil && cfg.Token == "" { // else served with no account: direct paths only
		return nil, errors.New("this machine has no certificate for its relay: nfltr login")
	}
	var id [4]byte
	_, _ = rand.Read(id[:])
	cfg.Agent, cfg.Events = "link-"+hex.EncodeToString(id[:]), inboxd.EventsOf(ctx)
	cfg.Logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	ln, err := nfnet.Listen(ctx, cfg, "link", linkOptions(l, cfg.AgentRelay, relayCap))
	if err != nil {
		return nil, err // never a typed nil
	}
	return ln, nil
}

// linkWait is how long the sender of a cp --link, or nfltr inbox send, waits
// for the relay to take a new link.
const linkWait = 15 * time.Second

// give is item id's link, served: made now when it has none. One that the
// relay does not take is ended again. once: for one device.
func (s items) give(id int, relay func() (string, error), once bool) *xfer.Link {
	fail := func(err error) *xfer.Link { return &xfer.Link{Item: id, Error: err.Error()} }
	var it item
	if err := s.read(id, ".json", &it); err != nil {
		return fail(errors.New("what arrived could not be noted there"))
	}
	if it.bytes() > inboxd.LinkBytes {
		return fail(errTooBig(it.bytes()))
	}
	at, err := relay()
	if err != nil {
		return fail(err)
	}
	l, err := s.make(id, at, time.Now(), once)
	if err != nil {
		return fail(err)
	}
	if err := s.served(id, l, linkWait); err != nil {
		return fail(cmp.Or(s.end(id), err))
	}
	return &xfer.Link{Address: l.Address, Expires: l.Expires.Unix(), Downloads: l.Downloads, Once: l.Once, Item: id}
}

func errTooBig(n int64) error {
	return fmt.Errorf("a link serves at most %s, and this is %s: send it in parts, or to a machine (nfltr inbox send <item> <machine>)", anonshare.Size(inboxd.LinkBytes), anonshare.Size(anonshare.Over(n, inboxd.LinkBytes)))
}
