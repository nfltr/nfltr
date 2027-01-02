// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agenthold

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/filelock"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// With --replace the second goes on, and takes the lock once the first
// is gone (Takeover.tla Acquire), so a third is refused again.
func TestReplaceTakesTheLockOnceTheFirstIsGone(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))
	first, err := Hold("relay:443", "home", false)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Hold("relay:443", "home", true)
	if err != nil {
		t.Fatalf("--replace: %v", err)
	}
	defer second()
	first()
	path := Path("relay:443", "home")
	for deadline := stalltest.NewDeadline(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if u, err := filelock.TryLock(path); errors.Is(err, filelock.ErrLocked) && readHolder(nextOf(path)) == "another process" { // and is done writing its name
			break
		} else if err == nil {
			u()
		}
		if deadline.Passed() {
			t.Fatal("the --replace process never took the lock")
		}
	}
	if _, err := Hold("relay:443", "home", false); !errors.As(err, new(*ErrAgentHeld)) {
		t.Fatalf("a third: %v, want refused", err)
	}
}

// The relay's replaced notice (core/session errReplacedSessionStatus),
// through Run's wrapping, is exit 13 (Takeover.tla Notice; mutant
// notice-ignored is the SDK's connend.FatalReplaced); a refusal 14.
func TestHeldExit(t *testing.T) {
	notice := status.Error(codes.FailedPrecondition, "this session was replaced by a newer one with the same agent ID and key")
	var b strings.Builder
	for _, tc := range []struct {
		err  error
		want int
	}{
		{fmt.Errorf("every service has stopped: %w", notice), ExitReplaced},
		{&ErrAgentHeld{Agent: "a", Holder: "p"}, ExitAgentHeld},
		{errors.New("every service has stopped"), -1},
	} {
		if got := HeldExit(&b, tc.err); got != tc.want {
			t.Errorf("HeldExit(%v) = %d, want %d", tc.err, got, tc.want)
		}
	}
}

// A second holder of an agent at a relay is refused naming the first;
// another agent, or the same agent at another relay, is not (relay-core
// spec/Takeover.tla DuplicateRefused; mutant no-lock).
func TestHoldRefusesASecondHolder(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))
	release, err := Hold("relay:443", "db", false)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	held, ok := errors.AsType[*ErrAgentHeld](func() error { _, err := Hold("relay:443", "db", false); return err }())
	if !ok || !strings.Contains(held.Holder, "process ") {
		t.Fatalf("a second holder: %v, want refused naming the first", held)
	}
	for _, other := range [][2]string{{"relay:443", "web"}, {"other:443", "db"}} {
		r, err := Hold(other[0], other[1], false)
		if err != nil {
			t.Fatalf("%v: %v", other, err)
		}
		r()
	}
}

// Holder names who holds an agent and whether it serves the inbox: no
// one, a process that serves the agent (Hold), the one that serves the
// inbox under it (HoldInbox); a record its holder left when it was killed
// is no holder.
func TestHolderTellsTheInboxFromAnotherProcess(t *testing.T) {
	//serial: sets NFLTR_CONFIG for the process
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))
	if h, inbox, held := Holder("relay:443", "home"); held || inbox || h != "" {
		t.Fatalf("no holder: %q %v %v", h, inbox, held)
	}
	release, err := Hold("relay:443", "home", false)
	if err != nil {
		t.Fatal(err)
	}
	if h, inbox, held := Holder("relay:443", "home"); !held || inbox || !strings.HasPrefix(h, "process ") {
		t.Fatalf("a serving process: %q inbox %v held %v, want held and no inbox", h, inbox, held)
	}
	release()
	if _, _, held := Holder("relay:443", "home"); held {
		t.Fatal("held after its release")
	}
	release, err = HoldInbox("relay:443", "home", false)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if h, inbox, held := Holder("relay:443", "home"); !held || !inbox || !strings.HasPrefix(h, "process ") {
		t.Fatalf("the inbox's process: %q inbox %v held %v, want held and the inbox", h, inbox, held)
	}
	if _, err := Hold("relay:443", "home", false); !errors.As(err, new(*ErrAgentHeld)) {
		t.Fatalf("a second holder beside the inbox's: %v, want refused", err)
	}
	// A killed holder's record stays; the kernel released its lock.
	if err := os.WriteFile(Path("relay:443", "gone")+".holder", []byte("process 1 (nfltr serve x)"), 0o600); err != nil {
		t.Fatal(err)
	}
	if h, _, held := Holder("relay:443", "gone"); held {
		t.Fatalf("a record with no lock held reads as held by %q", h)
	}
}
