// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// setInbox points the config at a dir of its own with the inbox setting.
func setInbox(t *testing.T, dir string) {
	t.Helper()
	if os.Getenv("NFLTR_CONFIG") == "" {
		t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
	}
	if err := cliconfig.SaveConfig(cliconfig.NfltrConfig{Inbox: dir}); err != nil {
		t.Fatal(err)
	}
}

// The inbox is one more agent entry while the setting is on, the same
// File while its directory is; a file serving the inbox's agent itself is
// refused naming nfltr inbox off; off drops it.
func TestInboxEntry(t *testing.T) {
	old := Inbox
	t.Cleanup(func() { Inbox = old })
	made := 0
	var ran context.Context // the last made inbox's
	Inbox = func(ctx context.Context, dir string) (*File, error) {
		made++
		ran = ctx
		return &File{Agent: "laptop", Identity: &tunnelcli.Config{}, keys: map[string]string{"laptop": "k"}}, nil
	}
	setInbox(t, "/in")
	var in inboxer
	defer in.stop(nil)
	f := &File{}
	if err := in.add(context.Background(), f); err != nil || f.Inbox == nil {
		t.Fatalf("on: %v, inbox %v", err, f.Inbox)
	}
	es := entriesOf(f, RunOptions{Drain: time.Second}, newServiceStates())
	if len(es) != 1 || es[0].Name != "laptop" || es[0].file != f.Inbox || es[0].HTTP.Drain != time.Second {
		t.Fatalf("entries %+v, want the inbox agent", es)
	}
	f2 := &File{}
	if err := in.add(context.Background(), f2); err != nil || f2.Inbox != f.Inbox || made != 1 {
		t.Fatalf("same dir: %v, made %d", err, made)
	}
	if err := in.add(context.Background(), &File{Agent: "laptop"}); err == nil || !strings.Contains(err.Error(), "nfltr inbox off") {
		t.Fatalf("clash: %v", err)
	}
	if in.f == nil {
		t.Fatal("a refused reload stopped the running inbox")
	}
	// Only off tells the inbox's senders so: a new directory and a stop of
	// nfltr up cut them, and they go on once it is back.
	moved := ran
	setInbox(t, "/in2")
	if err := in.add(context.Background(), &File{}); err != nil || moved.Err() == nil || errors.Is(context.Cause(moved), ErrInboxOff) {
		t.Fatalf("a new directory: %v, the old inbox's end %v", err, context.Cause(moved))
	}
	setInbox(t, "")
	f3 := &File{}
	if err := in.add(context.Background(), f3); err != nil || f3.Inbox != nil || servesNothing(f3) != true || !errors.Is(context.Cause(ran), ErrInboxOff) {
		t.Fatalf("off: %v, inbox %v, its end %v", err, f3.Inbox, context.Cause(ran))
	}
}

// A change of the setting reloads a running nfltr up (its SIGHUP path).
func TestWatchInboxReloads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		setInbox(t, "")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		hup := make(chan os.Signal, 1)
		go watchInbox(ctx, "", hup)
		time.Sleep(3 * inboxPoll) // the watch read the setting, and polled it
		select {
		case <-hup:
			t.Fatal("reloaded with no change")
		default:
		}
		setInbox(t, "/in")
		time.Sleep(2 * inboxPoll)
		select {
		case <-hup:
		default:
			t.Fatal("nfltr inbox on did not reload nfltr up")
		}
	})
}

// A setting that changed after nfltr up read it and before it watches it is
// no less a change: nfltr inbox on --store right after nfltr inbox on, which
// had started the service, was never served.
func TestWatchInboxSeesAChangeWhileItStarts(t *testing.T) {
	//serial: the setting is this process's
	synctest.Test(t, func(t *testing.T) {
		setInbox(t, "/second")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		hup := make(chan os.Signal, 1)
		go watchInbox(ctx, "/first", hup)
		time.Sleep(2 * inboxPoll)
		select {
		case <-hup:
		default:
			t.Fatal("nfltr up serves the setting of before")
		}
	})
}

// A second nfltr up here (beside the daemon) finds the inbox's agent held:
// it leaves the inbox to that process and keeps running, never exits 14.
func TestInboxHeldElsewhereIsLeft(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
	release, err := agenthold.Hold("127.0.0.1:1", "laptop", false)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	in := &File{Agent: "laptop", Identity: &tunnelcli.Config{Server: "127.0.0.1:1"}, keys: map[string]string{"laptop": "k"}}
	ctx, cancel := stalltest.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := Run(ctx, &File{Inbox: in, inboxDir: "/in"}, io.Discard, RunOptions{}); err != nil {
		t.Fatalf("nfltr up beside the inbox's holder: %v, want it left and up running", err)
	}
	if ctx.Err() == nil {
		t.Fatal("nfltr up returned before it was stopped")
	}
}

// The inbox's agent held by a process that does not serve the inbox
// (nfltr serve with no --agent): nfltr up says once that nothing receives
// and how to free the agent, serves the rest, and starts the inbox within
// inboxPoll of that process's end, with no restart. Before, it logged
// "served by another process" and never started it.
func TestInboxStartsOnceItsAgentIsFree(t *testing.T) {
	//serial: sets NFLTR_CONFIG and the default logger for the process
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
	var logged lockedBuffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	synctest.Test(t, func(t *testing.T) {
		serve, err := agenthold.Hold("127.0.0.1:1", "laptop", false)
		if err != nil {
			t.Fatal(err)
		}
		type got struct {
			release func()
			waited  bool
			err     error
		}
		waiting, done := make(chan struct{}), make(chan got, 1)
		go func() {
			r, waited, err := waitInbox(t.Context(), "127.0.0.1:1", "laptop", false, func() { close(waiting) })
			done <- got{r, waited, err}
		}()
		<-waiting // nfltr up serves the rest meanwhile
		time.Sleep(3 * inboxPoll)
		synctest.Wait()
		if len(done) != 0 {
			t.Fatal("the inbox took an agent another process holds")
		}
		for _, want := range []string{"inbox: NOT RECEIVING", `its agent \"laptop\" is served on this machine by a process without the inbox`, "nfltr serve <service> --agent <service>", "the inbox starts within 5s of its end", "nfltr inbox off"} {
			if !strings.Contains(logged.String(), want) {
				t.Fatalf("the log lacks %q:\n%s", want, logged.String())
			}
		}
		if n := strings.Count(logged.String(), "NOT RECEIVING"); n != 1 {
			t.Fatalf("said %d times, want once", n)
		}
		serve() // that process ends
		time.Sleep(inboxPoll)
		synctest.Wait()
		if len(done) != 1 {
			t.Fatalf("the inbox did not start within %s of its agent's release", inboxPoll)
		}
		g := <-done
		if g.err != nil || g.release == nil || !g.waited {
			t.Fatalf("after the release: %+v", g)
		}
		defer g.release()
		if _, inbox, held := agenthold.Holder("127.0.0.1:1", "laptop"); !held || !inbox {
			t.Fatalf("the agent's holder: held %v, inbox %v; want this process, serving the inbox", held, inbox)
		}
	})
}

// Another nfltr up that serves the inbox (the daemon) is left to it, said
// as that; a stop while this one waits ends the wait.
func TestInboxLeftToTheProcessThatServesIt(t *testing.T) {
	//serial: sets NFLTR_CONFIG and the default logger for the process
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
	var logged lockedBuffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	synctest.Test(t, func(t *testing.T) {
		daemon, err := agenthold.HoldInbox("127.0.0.1:1", "laptop", false)
		if err != nil {
			t.Fatal(err)
		}
		defer daemon()
		ctx, cancel := context.WithCancel(t.Context())
		waiting, done := make(chan struct{}), make(chan error, 1)
		go func() {
			r, _, err := waitInbox(ctx, "127.0.0.1:1", "laptop", false, func() { close(waiting) })
			if r != nil {
				err = errors.New("took the lock the daemon holds")
			}
			done <- err
		}()
		<-waiting
		if s := logged.String(); !strings.Contains(s, "inbox: served by another process on this machine") || strings.Contains(s, "NOT RECEIVING") {
			t.Fatalf("the log beside the inbox's own process:\n%s", s)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}
