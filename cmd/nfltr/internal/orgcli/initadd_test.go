// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// lagBox is a relay whose member log mailbox still holds the log before
// the last entry (the issuer publishes its log on the round after its
// answer, and nfltr org init stops its own issuer at the answer), and
// whose next publish of that log comes late (the service init installs
// is still starting).
type lagBox struct{ *memBox }

func (b lagBox) Append(ctx context.Context, box string, p []byte, o mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	if strings.HasSuffix(box, ".log") {
		time.Sleep(300 * time.Millisecond)
	}
	return b.memBox.Append(ctx, box, p, o)
}

// unpublishLast puts back the member log the issuer published before its
// last entry.
func unpublishLast(t *testing.T, b *memBox) {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	for name, envs := range b.boxes {
		if !strings.HasSuffix(name, ".log") || len(envs) == 0 {
			continue
		}
		var m orgpki.LogMessage
		if err := json.Unmarshal(envs[len(envs)-1].Payload, &m); err != nil {
			t.Fatal(err)
		}
		m.Lines = m.Lines[:len(m.Lines)-1]
		p, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		envs[len(envs)-1].Payload = p
		return
	}
	t.Fatal("init published no member log")
}

// nfltr machines add right after nfltr org init adds the machine, every
// time: this machine's own member log (the one its join was answered
// with) admits it while the relay still holds the log from before the
// join (the docs runner's organisation guide failed 8 in 30 runs with
// "the organisation's member log does not admit this machine"). 50 runs
// of init then add.
func TestMachinesAddRightAfterInit(t *testing.T) {
	for i := range 50 {
		h := newHarness(t)
		h.setNow(time.Now())
		box := newMemBox()
		h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
		h.env.self = func() (string, error) { return "home-server", nil }
		if code, out, errs := h.run("", "init", "--recovery-out", filepath.Join(h.tmp, "recovery.key")); code != 0 {
			t.Fatalf("run %d: init: exit %d\n%s%s", i, code, out, errs)
		}
		unpublishLast(t, box)
		lag := lagBox{box}
		h.env.mailbox = func() (orgenrol.Mailbox, error) { return lag, nil }
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { // the service init installs (nfltr daemon), starting as add runs
			defer close(done)
			_ = transportcli.OrgIssuer(h.env.dir, lag, slog.New(slog.NewTextHandler(io.Discard, nil)), h.env.now).Run(ctx)
		}()
		bundle, ok, err := mintLoginBundle(h.env, "work-laptop", "all", time.Now())
		cancel()
		<-done
		if err != nil || !ok || !strings.Contains(bundle, "token ") {
			t.Fatalf("run %d: machines add right after init: ok %v, %v", i, ok, err)
		}
	}
}

// A machine the member log does not admit (neither the published log nor
// its own) is refused before anything is signed, and told the commands
// that put it back in.
func TestMachinesAddOutOfTheLogNamesTheNextStep(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.setNow(time.Now())
	box := newMemBox()
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	h.env.self = func() (string, error) { return "home-server", nil }
	if code, out, errs := h.run("", "init", "--recovery-out", filepath.Join(h.tmp, "recovery.key")); code != 0 {
		t.Fatalf("init: exit %d\n%s%s", code, out, errs)
	}
	unpublishLast(t, box)
	held := filepath.Join(h.env.dir, "machine", orgmachine.LogFile)
	data, err := os.ReadFile(held)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if err := os.WriteFile(held, []byte(strings.Join(lines[:len(lines)-1], "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	far := filepath.Join(t.TempDir(), "org") // the issuer runs elsewhere: on its own machine, its log would admit this one
	if err := os.Rename(h.env.dir, far); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(h.env.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(far, "machine"), filepath.Join(h.env.dir, "machine")); err != nil {
		t.Fatal(err)
	}
	_, ok, err := mintLoginBundle(h.env, "work-laptop", "all", time.Now())
	if ok || err == nil || !strings.Contains(err.Error(), "does not admit this machine: nfltr machines add <new-name> on an admin's machine of the organisation, then nfltr join --code-file - here with its code") {
		t.Fatalf("ok %v, %v", ok, err)
	}
}

// nfltr machines add on the issuer's machine when its own join failed
// (nfltr org init says the organisation is made but this machine did not
// join): the organisation's root signs the code, as mintLoginBundle says.
// Before, it was handed an env without its roots and refused: "the
// organisation's root is of kind ..., which this nfltr does not know"
// (the control plane smoke).
func TestMachinesAddOnAnIssuerThatIsNoMemberSignsWithTheRoot(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.setNow(time.Now())
	box := newMemBox()
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	h.env.self = func() (string, error) { return "home-server", nil }
	if code, out, errs := h.run("", "init", "--recovery-out", filepath.Join(h.tmp, "recovery.key")); code != 0 {
		t.Fatalf("init: exit %d\n%s%s", code, out, errs)
	}
	if err := os.RemoveAll(filepath.Join(h.env.dir, "machine")); err != nil { // the join that failed
		t.Fatal(err)
	}
	bundle, ok, err := mintLoginBundle(h.env, "work-laptop", "all", time.Now())
	if err != nil || !ok || !strings.Contains(bundle, "token ") {
		t.Fatalf("machines add on an issuer that is no member: ok %v, %v", ok, err)
	}
}
