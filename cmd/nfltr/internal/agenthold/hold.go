// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package agenthold keeps one process per agent of a relay on this
// machine: nfltr up, nfltr serve and nfltr http hold its lock.
package agenthold

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/internal/platform/filelock"
)

// One process serves an agent of a relay on this machine (relay-core
// spec/Takeover.tla): nfltr up, nfltr
// serve (in upcli.Run) and nfltr http hold it here. The relay lets a newer connection of
// the same agent and credential replace the older and tells the older (it
// cannot tell a live holder from one that died unseen, so it cannot
// refuse); the machine can: a lock the kernel releases however its holder
// ends. So a second process here is refused naming the first, unless it
// passes --replace: then the relay replaces the first, which exits 13
// (ExitReplaced), and the second takes the lock once the first is gone.

// Exit statuses of nfltr up and nfltr serve for a held agent.
const (
	ExitReplaced  = 13 // another process took this agent over: this one stopped
	ExitAgentHeld = 14 // another process on this machine serves this agent: refused at start
)

// ErrAgentHeld is the refusal at start: Holder names the running process,
// Fix how this one can run beside it ("": one nfltr up file for both, or
// another agent name), as its command knows (nfltr serve).
type ErrAgentHeld struct{ Agent, Holder, Fix string }

func (e *ErrAgentHeld) Error() string {
	fix := e.Fix
	if fix == "" {
		fix = "run both services in one process (nfltr up -c FILE), give this one another agent name"
	}
	return fmt.Sprintf("agent %q is already served on this machine by %s: %s, or pass --replace to take the agent over (the running one exits %d)", e.Agent, e.Holder, fix, ExitReplaced)
}

// HeldExit writes err's message and returns its exit status when err is
// a held agent's refusal (ExitAgentHeld) or this process's agent taken
// over (ExitReplaced); -1 for any other error.
func HeldExit(w io.Writer, err error) int {
	if _, held := errors.AsType[*ErrAgentHeld](err); held {
		fmt.Fprintf(w, "Error: %v\n", err)
		return ExitAgentHeld
	}
	if c, ok := cliutil.FatalClassOf(err); ok && c == cliutil.FatalReplaced {
		fmt.Fprintln(w, "Error: "+replacedBy())
		return ExitReplaced
	}
	return -1
}

// replacedBy says who took this process's agent over and what to do. The
// relay says only that a newer connection has it. A process of this machine
// that did it (--replace) left its name here (hold), so without one it was
// another machine with this one's certificate.
func replacedBy() string {
	if by := takenHere(); by != "" {
		return fmt.Sprintf("another process took the agent over: %s on this machine (--replace); this one stopped", by)
	}
	here, err := os.Hostname()
	if err != nil {
		here = "this machine"
	}
	return fmt.Sprintf(`another process took the agent over with this machine's certificate, from another machine or another config directory (the relay does not say which); this one, on %s, stopped
If you did not start nfltr elsewhere to take over, %s was copied. On the copy: stop nfltr, move its config directory away and run nfltr login (not nfltr logout, which can revoke this machine's certificate too). Then start nfltr here again`,
		here, filepath.Dir(cliconfig.ConfigPath()))
}

// held are the locks this process asked for.
var held sync.Map

// takenHere names the process of this machine that waits for a lock of this
// process, or took it since ("": none).
func takenHere() (by string) {
	own := fmt.Sprintf("process %d (", os.Getpid())
	held.Range(func(path, _ any) bool {
		for _, l := range []string{nextOf(path.(string)), path.(string)} { // in the order a taker goes through them
			unlock, err := filelock.TryLock(l)
			if err == nil {
				unlock()
			} else if h := readHolder(l); errors.Is(err, filelock.ErrLocked) && !strings.HasPrefix(h, own) {
				by = h
				return false
			}
		}
		return true
	})
	return by
}

// nextOf is the lock a process holds while it waits for the lock at path
// (--replace).
func nextOf(path string) string { return path + ".next" }

// Path is the lock of agent at relay on this machine, beside the config.
func Path(relay, agent string) string {
	sum := sha256.Sum256([]byte(relay))
	return filepath.Join(filepath.Dir(cliconfig.ConfigPath()), "serve", hex.EncodeToString(sum[:8])+"."+agent+".lock")
}

// Hold takes this machine's lock of agent at relay and records this
// process as its holder; release ends both. Held by another process: an
// *ErrAgentHeld, or with replace the lock is taken in the background once
// the holder is gone (Takeover.tla Acquire).
func Hold(relay, agent string, replace bool) (release func(), err error) {
	return hold(relay, agent, replace, "")
}

// inboxNote ends the holder record of a process that serves the inbox
// under the agent (HoldInbox): after the record's closing bracket, where
// no command line reaches.
const inboxNote = " serving the inbox"

// HoldInbox is Hold by the process that serves the inbox under agent
// (nfltr up): Holder tells it from one that serves the agent without it.
func HoldInbox(relay, agent string, replace bool) (release func(), err error) {
	return hold(relay, agent, replace, inboxNote)
}

// Holder names the process that holds agent's lock at relay on this
// machine, as it recorded itself, and whether it serves the inbox
// (HoldInbox); held false when no process holds it. It takes the lock for
// an instant only when a holder's record is there.
func Holder(relay, agent string) (holder string, inbox, held bool) {
	path := Path(relay, agent)
	if _, err := os.Stat(path + ".holder"); err != nil {
		return "", false, false
	}
	unlock, err := filelock.TryLock(path)
	if err == nil { // a record its holder left when it was killed
		unlock()
		return "", false, false
	}
	if !errors.Is(err, filelock.ErrLocked) {
		return "", false, false
	}
	holder = readHolder(path)
	return holder, strings.HasSuffix(holder, inboxNote), true
}

func hold(relay, agent string, replace bool, note string) (release func(), err error) {
	path := Path(relay, agent)
	held.Store(path, true)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory: owner only, rwx
		return nil, err
	}
	unlock, err := filelock.TryLock(path)
	switch {
	case err == nil:
		return recordHolder(path, unlock, note), nil
	case !errors.Is(err, filelock.ErrLocked):
		return nil, err
	case !replace:
		return nil, &ErrAgentHeld{Agent: agent, Holder: readHolder(path)}
	}
	waited := func() {}
	if unlock, err := filelock.TryLock(nextOf(path)); err == nil {
		waited = recordHolder(nextOf(path), unlock, "")
	}
	var end func()
	taken, recorded := make(chan struct{}), make(chan struct{})
	go func() {
		if unlock, err := filelock.Lock(path); err == nil {
			close(taken)
			end = recordHolder(path, unlock, note)
			waited()
			close(recorded)
		}
	}()
	return func() {
		select {
		case <-taken:
			<-recorded
			end()
		default: // ponytail: a Lock still waiting is left to the process's exit
		}
	}, nil
}

// recordHolder writes this process, and note after it, into the holder
// file beside the lock.
func recordHolder(path string, unlock func(), note string) func() {
	_ = os.WriteFile(path+".holder", []byte(fmt.Sprintf("process %d (%s)%s", os.Getpid(), strings.Join(os.Args, " "), note)), 0o600) // #nosec G703 -- the holder file beside this config's lock (Path)
	return func() { _ = os.Remove(path + ".holder"); unlock() }
}

// readHolder names the lock's holder as it recorded itself.
func readHolder(path string) string {
	b, err := os.ReadFile(path + ".holder") // #nosec G304 -- the holder file beside this config's lock (Path)
	if err != nil || len(b) == 0 {
		return "another process"
	}
	return string(b)
}

// Start is Hold at a command's start (nfltr http, nfltr share): the
// release and -1, or the exit status after writing why to w.
func Start(w io.Writer, relay, agent string, replace bool) (release func(), code int) {
	release, err := Hold(relay, agent, replace)
	if err != nil {
		if code := HeldExit(w, err); code >= 0 {
			return nil, code
		}
		fmt.Fprintf(w, "Error: %v\n", err)
		return nil, 1
	}
	return release, -1
}
