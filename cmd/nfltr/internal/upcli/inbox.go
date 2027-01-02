// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
)

// Inbox, set by catcli, is the inbox's agent (nfltr inbox on): a File
// serving <machine>/inbox from dir until ctx ends; nil in a build
// without it.
var Inbox func(ctx context.Context, dir string) (*File, error)

// InboxLinks, set by catcli, serves the links to what the inbox received
// (nfltr cp --link, nfltr inbox send) until ctx ends.
var InboxLinks func(ctx context.Context)

// inboxPoll is how often nfltr up reads the inbox setting (nfltr inbox
// on|off), reloading when it changed.
var inboxPoll = 5 * time.Second

// inboxer is nfltr up's inbox: the File of the setting's directory, kept
// while the setting is (a reload with the same directory keeps it, its
// sessions untouched).
type inboxer struct {
	dir    string
	f      *File
	cancel context.CancelCauseFunc
}

// ErrInboxOff is the cause that ends the inbox's ctx when nfltr inbox off
// was run: its transfers under way are told so.
var ErrInboxOff = errors.New("the inbox was switched off")

// add sets f.Inbox from the setting; a file whose agent the inbox's
// would clash with is refused.
func (in *inboxer) add(ctx context.Context, f *File) error {
	dir := cliconfig.InboxDir()
	if dir == "" || Inbox == nil {
		in.stop(ErrInboxOff)
		return nil
	}
	cur := in.f
	if dir != in.dir || cur == nil { // a new directory: the running one stays until this one is made
		ictx, cancel := context.WithCancelCause(ctx)
		nf, err := Inbox(ictx, dir)
		if err == nil {
			err = clash(f, nf.Agent)
		}
		if err != nil {
			cancel(nil)
			return err
		}
		in.stop(nil)
		in.dir, in.f, in.cancel = dir, nf, cancel
	} else if err := clash(f, cur.Agent); err != nil {
		return err
	}
	f.Inbox, f.inboxDir = in.f, dir
	return nil
}

// clash refuses a file that serves the inbox's agent itself.
func clash(f *File, name string) error {
	if f.Agent == name || slices.ContainsFunc(f.Services, func(s Service) bool { return s.Name == name }) {
		return fmt.Errorf("the inbox (nfltr inbox on) serves as agent %q, which this file serves too: give the file another agent: name, or turn the inbox off (nfltr inbox off)", name)
	}
	return nil
}

func (in *inboxer) stop(why error) {
	if in.cancel != nil {
		in.cancel(why)
	}
	*in = inboxer{}
}

// watchInbox signals hup when the inbox setting is not last, the one that is
// served, any more, until ctx ends: nfltr inbox on|off reaches a running nfltr
// up by its reload, also one that has only begun.
func watchInbox(ctx context.Context, last string, hup chan<- os.Signal) {
	t := time.NewTicker(inboxPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if d := cliconfig.InboxDir(); d != last {
			last = d
			select {
			case hup <- syscall.SIGHUP:
			default: // a reload is pending
			}
		}
	}
}

// waitInbox takes the lock of the inbox's agent at relay for this process
// (agenthold.HoldInbox). While another process on this machine holds it,
// it says so once, calls waiting once (this nfltr up serves the rest) and
// asks again every inboxPoll: the inbox starts within that of the holder's
// end, with no restart. Another nfltr up that serves the inbox (the
// daemon) is left to it; a holder that serves the agent without the inbox
// (nfltr serve with no --agent) is named with the way out, since no one
// receives meanwhile. waited: it called waiting. A nil release with no
// error: ctx ended first.
func waitInbox(ctx context.Context, relay, agent string, replace bool, waiting func()) (release func(), waited bool, err error) {
	t := time.NewTicker(inboxPoll)
	defer t.Stop()
	for first := true; ; first = false {
		release, err = agenthold.HoldInbox(relay, agent, replace)
		if _, held := errors.AsType[*agenthold.ErrAgentHeld](err); !held {
			return release, !first, err
		}
		if first {
			if _, inbox, _ := agenthold.Holder(relay, agent); inbox {
				slog.Default().Warn("inbox: served by another process on this machine; this one serves the rest, and the inbox once that one ends", "err", err)
			} else {
				slog.Default().Error(fmt.Sprintf("inbox: NOT RECEIVING: its agent %q is served on this machine by a process without the inbox, and one process serves an agent. Stop that one and start it under an agent of its own (nfltr serve <service> --agent <service> ..., or another agent: in its nfltr up file): the inbox starts within %s of its end. Or turn the inbox off: nfltr inbox off", agent, inboxPoll), "err", err)
			}
			waiting()
		}
		select {
		case <-ctx.Done():
			return nil, true, nil
		case <-t.C:
		}
	}
}
