// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package execsvc is a program served as an nfltr service: each session
// the service's queue accepts (admitted, and recorded, by the agent
// before it is queued) starts the program with the session's bytes as
// its stdin and its stdout framed back (catproto), ending with its exit
// status. Its process group ends with the session. Served by `nfltr up` (exec: [argv]) and
// `nfltr serve --exec`.
package execsvc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/catproto"
	"github.com/nfltr/nfltr/internal/platform/agentenv"
	"github.com/nfltr/nfltr/internal/platform/procguard"
)

// drain bounds how long a session reads the client's bytes after the
// program's exit (so its status is not cut by a reset), and how long the
// status waits for a child holding the program's stdout.
const drain = 2 * time.Second

// cutPoll is how often a session whose client half closed checks for its
// cut: past the half close a read returns io.EOF until the session is cut
// (a queued session's link.ErrReset: a revoke, the client gone), and
// nothing else says so. Every keepalive it also sends an
// empty frame: a client that vanished past its half close is seen only by
// a write (the relay's to it fails and it cuts this end; peerlink's join
// watches only the connection's end then).
const (
	cutPoll   = 100 * time.Millisecond
	keepalive = time.Second
)

// GuardCommand is the guard on the far side of sudo (`nfltr exec-guard
// PROGRAM [ARG...]` as the program's user, docs/guides/nfltr-up.md): the
// serving user cannot signal another user's processes and sudo relays a
// signal to its child only, so this guard, its child, leads the program's
// group as that user. It forwards the session's end (sudo relays the
// group's SIGTERM) to the group, ends what the program left in it once
// the program exits (its stdin's end: the client or nfltr up gone), and
// SIGKILLs it once sudo is gone (the SIGKILL that follows, or nfltr up
// killed).
const GuardCommand = "exec-guard"

// SweepFlag: `nfltr exec-guard --sweep`, as the dedicated user under
// sudo, SIGKILLs every process of that user. A program can kill its
// guard before it ends what the program left, so nfltr runs the sweep
// itself (Service.Sweep) when it starts serving and after every session.
const SweepFlag = "--sweep"

// sweepTimeout bounds one sweep (sudo included).
const sweepTimeout = 30 * time.Second

// SweepArgv is the sweep of an exec argv of the dedicated-user recipe,
// `sudo -n -u USER -- NFLTR exec-guard PROGRAM [ARG...]`: `sudo -n -u USER
// -- NFLTR exec-guard --sweep`; nil for an argv that runs no exec-guard
// under sudo. An exec-guard under sudo in another form is refused: its
// sweep could not be named.
func SweepArgv(argv []string) ([]string, error) {
	if len(argv) == 0 || filepath.Base(argv[0]) != "sudo" || !slices.Contains(argv, GuardCommand) {
		return nil, nil
	}
	if len(argv) > 7 && argv[1] == "-n" && argv[2] == "-u" && argv[3] != "" && argv[4] == "--" && argv[6] == GuardCommand && !strings.HasPrefix(argv[7], "-") {
		return []string{argv[0], "-n", "-u", argv[3], "--", argv[5], GuardCommand, SweepFlag}, nil
	}
	return nil, fmt.Errorf("an exec service run as its own user is written exactly sudo -n -u USER -- NFLTR exec-guard PROGRAM [ARG...]")
}

// Service is one exec service: Argv run for each session (no shell, nothing
// from the dialler), at most Max at once (0: no limit), each at most
// Timeout (0: none). Once, when set, serves one session and then runs.
// Sweep, when set (SweepArgv), runs before the first session and after
// each, one session at a time; once it fails every later session is
// refused (status -1, sweep_failed).
type Service struct {
	Argv    []string
	Max     int
	Timeout time.Duration
	Once    func()
	Sweep   []string
}

// Serve serves ln's sessions until ln's Accept fails (the agent stopping),
// then kills every running program's group.
func (s Service) Serve(ln net.Listener) error {
	stop := make(chan struct{})
	defer close(stop)
	var once sync.Once
	sl := &slots{max: s.Max}
	if s.Once != nil || s.Sweep != nil {
		sl.max = 1
	}
	sl.freed = sync.NewCond(&sl.mu)
	var swept atomic.Bool // false once a sweep failed: fail closed
	swept.Store(s.sweep("start"))
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			if !swept.Load() {
				refuse(c, "sweep_failed") // a process of the last session may run on
				return
			}
			if !sl.take() {
				refuse(c, "max_sessions") // before the program starts: status -1
				return
			}
			var ended bool
			defer func() { sl.release(ended) }()
			if !swept.Load() { // the sweep it waited for failed
				refuse(c, "sweep_failed")
				return
			}
			s.session(c, stop, &swept, func() { sl.ending(); ended = true })
			if s.Once != nil {
				once.Do(s.Once)
			}
		}()
	}
}

// slots counts a service's sessions against max (0: no limit). A session
// whose program has ended (ending: its sweep and status still to come)
// keeps its slot, but a session beyond max then waits for that end
// (at most sweepTimeout and drain) instead of being refused.
type slots struct {
	mu          sync.Mutex
	freed       *sync.Cond
	max         int
	open, ended int
}

// take reports whether a slot is free now or once an ending session ends.
func (sl *slots) take() bool {
	sl.mu.Lock()
	defer sl.mu.Unlock()
	for sl.max > 0 && sl.open >= sl.max {
		if sl.ended == 0 {
			return false
		}
		sl.freed.Wait()
	}
	sl.open++
	return true
}

// ending marks a taken slot's program ended; release frees the slot.
func (sl *slots) ending() {
	sl.mu.Lock()
	sl.ended++
	sl.mu.Unlock()
}

func (sl *slots) release(ended bool) {
	sl.mu.Lock()
	sl.open--
	if ended {
		sl.ended--
	}
	sl.freed.Broadcast()
	sl.mu.Unlock()
}

// session runs the program for c until it exits, the session is cut, the
// timeout or stop.
func (s Service) session(c net.Conn, stop <-chan struct{}, swept *atomic.Bool, ending func()) {
	defer c.Close() //nolint:errcheck
	w, err := catproto.NewExecWriter(c)
	if err != nil {
		return
	}
	cmd, err := command(s.Argv)
	var stdin io.WriteCloser
	if err == nil {
		cmd.Env = Env(os.Environ())
		cmd.Stdout, cmd.Stderr = w, os.Stderr
		cmd.WaitDelay = drain
		stdin, err = cmd.StdinPipe()
	}
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		slog.Default().Warn("exec service: start", "argv", s.Argv[0], "err", err)
		end(c, w, catproto.Exit{Status: -1, Reason: "start"}, nil)
		return
	}
	pid := cmd.Process.Pid
	var why atomic.Pointer[string]
	kill := func(reason string) {
		if why.CompareAndSwap(nil, &reason) {
			go func() { _ = procguard.Terminate(pid, pid) }()
		}
	}
	if s.Timeout > 0 {
		t := time.AfterFunc(s.Timeout, func() { kill("timeout") })
		defer t.Stop()
	}
	exited := make(chan struct{})
	go func() {
		select {
		case <-stop:
			kill("stop")
		case <-exited:
		}
	}()
	inDone := make(chan struct{})
	go feed(c, w, stdin, inDone, exited, func() { kill("cut") })
	err = cmd.Wait()
	close(exited)
	ending()
	exit := "exit"
	why.CompareAndSwap(nil, &exit)    // a later cut finds the group ended here
	_ = procguard.Terminate(pid, pid) // what the program left in its group
	if !s.sweep(*why.Load()) {
		swept.Store(false)
	}
	x := status(cmd, err)
	// A run the service ended is never the program's own status: one that
	// puts SIGTERM off, or exits 0 at it, would say it succeeded on an
	// input that was cut.
	if r := *why.Load(); r == "timeout" || r == "cut" {
		x = catproto.Exit{Status: -1, Reason: r}
	}
	end(c, w, x, inDone)
}

// sweep runs s.Sweep (none: true) after a session's end (or at the
// start), reporting whether it ended every process of the user; a
// failure is logged with sweep's output.
func (s Service) sweep(after string) bool {
	if s.Sweep == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), sweepTimeout)
	defer cancel()
	// nosemgrep: dangerous-exec-command -- SweepArgv of the operator's argv
	cmd := exec.CommandContext(ctx, s.Sweep[0], s.Sweep[1:]...) // #nosec G204 -- as above
	cmd.Env = Env(os.Environ())
	out, err := cmd.CombinedOutput()
	if err != nil {
		slog.Default().Error("exec service: sweep failed; refusing every later session until nfltr restarts",
			"after", after, "sweep", strings.Join(s.Sweep, " "), "err", err, "output", strings.TrimSpace(string(out)))
		return false
	}
	return true
}

// refuse ends c, a session the service does not start, with status -1
// and reason (max_sessions: beyond Max; sweep_failed): its client exits
// non-zero, saying why.
func refuse(c net.Conn, reason string) {
	defer c.Close() //nolint:errcheck
	if w, err := catproto.NewExecWriter(c); err == nil {
		end(c, w, catproto.Exit{Status: -1, Reason: reason}, nil)
	}
}

// end sends x, half closes c and reads the client's last bytes until its
// half close or drain (inDone: feed's end; nil when none runs).
func end(c net.Conn, w *catproto.ExecWriter, x catproto.Exit, inDone <-chan struct{}) {
	_ = w.End(x)
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = c.SetReadDeadline(time.Now().Add(drain))
	if inDone == nil {
		_, _ = io.Copy(io.Discard, c)
		return
	}
	<-inDone
}

// feed copies the session's bytes to the program's stdin. Its half close
// (io.EOF) closes stdin and the program runs on; any other end of the
// read is the session's cut (a reset, a revoke, the dialler gone, a relay
// that ended the stream short), which kills the group with stdin still
// open: the program never reads a cut as its input's end (it would run on
// a part of it), and stdin closes once it is gone (exec's Wait). Once the
// program stops reading, feed discards the
// bytes until either, so an unread byte never resets the status away.
// After the half close it polls the read (cutPoll) until the program
// exits (and pings every keepalive), so a later cut still kills the group.
func feed(c net.Conn, w *catproto.ExecWriter, stdin io.WriteCloser, done chan<- struct{}, exited <-chan struct{}, cut func()) {
	buf := make([]byte, 32<<10)
	var err error
	for err == nil {
		var n int
		n, err = c.Read(buf)
		if n > 0 && stdin != nil {
			if _, werr := stdin.Write(buf[:n]); werr != nil {
				_ = stdin.Close()
				stdin = nil
			}
		}
	}
	if !errors.Is(err, io.EOF) {
		cut() // before anything ends the program's input
	} else if stdin != nil {
		_ = stdin.Close()
	}
	close(done)
	t := time.NewTicker(cutPoll)
	defer t.Stop()
	for i := 1; errors.Is(err, io.EOF); i++ {
		select {
		case <-exited:
			return
		case <-t.C:
		}
		if i%int(keepalive/cutPoll) == 0 && w.Ping() != nil {
			break // the write found the cut (a TCP peer's RST: Linux's reads say io.EOF on)
		}
		_, err = c.Read(buf[:1])
	}
	cut()
}

func status(cmd *exec.Cmd, err error) catproto.Exit {
	switch {
	case cmd.ProcessState == nil:
		return catproto.Exit{Status: -1, Reason: "start"}
	case cmd.ProcessState.ExitCode() < 0:
		return catproto.Exit{Status: -1, Reason: "signal"}
	}
	_ = err
	return catproto.Exit{Status: cmd.ProcessState.ExitCode(), Reason: "exit"}
}

// Env is env without the relay keys and credentials it holds: every
// NFLTR_ variable (the API key, the machine key, TLS key files, the
// config path; any case, as Windows names them), then what node agents'
// children lose (agentenv.ForChild). Everything else is the program's,
// Windows' APPDATA and SystemRoot included.
func Env(env []string) []string {
	env = slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		k, _, _ := strings.Cut(kv, "=")
		return len(k) >= len("NFLTR_") && strings.EqualFold(k[:len("NFLTR_")], "NFLTR_")
	})
	return agentenv.ForChild(env)
}
