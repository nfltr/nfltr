// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// waitingRelay is approveRelay whose pulls wait for a message, as the
// relay's do.
type waitingRelay struct{ *approveRelay }

func (r waitingRelay) Pull(ctx context.Context, box string, after uint64, limit int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	for {
		envs, from, err := r.approveRelay.Pull(ctx, box, after, limit, 0)
		if err != nil || len(envs) > 0 || wait <= 0 {
			return envs, from, err
		}
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-time.After(10 * time.Millisecond): //realclock: the poll of the relay a real nfltr org init waits on
			wait -= 10 * time.Millisecond
		}
	}
}

// joinedSetup is approveSetup whose own machine joined at nfltr org init, as
// an admin of the member log.
func joinedSetup(t *testing.T, groups string) (*harness, *approveRelay) {
	t.Helper()
	h := newHarness(t)
	relay := &approveRelay{moveRelay: &moveRelay{boxes: map[string][]mailboxmsg.Envelope{}}}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return waitingRelay{relay}, nil }
	h.env.self = func() (string, error) { return "home-server", nil }
	h.env.daemon = func(io.Writer) error { return nil }
	h.ok("init", "--groups", groups, "--recovery-out", filepath.Join(h.tmp, "rec.key"))
	if _, err := orgmachine.Open(filepath.Join(h.env.dir, "machine")); err != nil {
		t.Fatalf("the root's machine did not join: %v", err)
	}
	h.enrol(strings.TrimSpace(h.ok("token", "--name", "web-1", "--group", "web")), "web-1")
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = orgenrol.Service{Mailbox: relay, Dir: h.env.dir, Logger: slog.New(slog.DiscardHandler), Now: h.clock, Wait: 20 * time.Millisecond}.Run(t.Context())
	}()
	t.Cleanup(func() { <-done }) // before TempDir's cleanup: a round still writing there failed it
	waitFor(t, "the issuer puts its status", func() (ok bool) { _, ok = relay.member(t, "web-1"); return ok })
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
	return h, relay
}

// rootKey is the organisation's root key, the one key h's store holds.
func (h *harness) rootKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	if len(h.keys.keys) != 1 {
		t.Fatalf("%d keys in the store, want the root's alone", len(h.keys.keys))
	}
	for _, k := range h.keys.keys {
		return k
	}
	return nil
}

// root-not-recorded (relay spec/rootheld/RulesFloor.tla RootSign): the
// root's own machine knows the number of each list the root signed as soon
// as its carrier took it, so the next checkpoint it signs names it though a
// relay shows it nothing newer.
func TestTheRootsMachineKnowsWhatTheRootSigned(t *testing.T) {
	t.Parallel()
	h, relay := joinedSetup(t, "web")
	if got := ownNewest(h.env.dir); got != (orglog.Numbers{}) {
		t.Fatalf("before any list: %+v", got)
	}
	h.accessOK("allow", "web", "web-1/ssh") // no version yet: only the rules say it
	if got := ownNewest(h.env.dir); got != (orglog.Numbers{Rules: 1}) {
		t.Fatalf("after the first nfltr access allow: %+v", got)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hb := &hostedOver{approveRelay: relay, delegate: pub}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return hb, nil }
	h.ok("delegate")
	h.accessOK("allow", "web", "web-1/pg")
	want := orglog.Numbers{Rules: 2, Version: h.verified(t, hb.puts[len(hb.puts)-1]).Number}
	if got := ownNewest(h.env.dir); got != want {
		t.Fatalf("after nfltr access allow: %+v, want %+v", got, want)
	}
	h.accessOK("remove", "web", "web-1/pg")
	if got := ownNewest(h.env.dir); got.Rules != 3 || got.Version <= want.Version {
		t.Fatalf("after nfltr access remove: %+v", got)
	}
}

// A number an admin's stolen key signed is above the root's lists: the
// root's next rules and version go above it, so the organisation goes on.
func TestTheRootCountsOnAboveAFalseNumber(t *testing.T) {
	t.Parallel()
	h, relay := joinedSetup(t, "web")
	m, err := orgmachine.Open(filepath.Join(h.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	stolen := orglog.Numbers{Rules: 40, Version: 1 << 61}
	cp, err := firstCheckpoint(h.rootKey(t), h.memberLines(t), stolen, h.clock())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.TakeSequenced(h.memberLines(t), cp); err != nil {
		t.Fatal(err)
	}
	if got := ownNewest(h.env.dir); got != stolen {
		t.Fatalf("the false checkpoint raised the machine to %+v", got)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hb := &hostedOver{approveRelay: relay, delegate: pub}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return hb, nil }
	h.ok("delegate")
	h.accessOK("allow", "web", "web-1/pg")
	if n := relay.policyOf(t).Number; n != 41 {
		t.Fatalf("the root's next rules are number %d, want 41", n)
	}
	if n := h.verified(t, hb.puts[0]).Number; n != stolen.Version+1 {
		t.Fatalf("the root's next version is %d, want %d", n, stolen.Version+1)
	}
}

// nfltr org init's checkpoint names the rules it signs, and org status says
// which numbers the checkpoint names and which are in force.
func TestStatusShowsTheNumbersTheCheckpointNames(t *testing.T) {
	t.Parallel()
	h, _ := joinedSetup(t, "all,web")
	c, err := orglog.ParseCheckpoint(h.memberCheckpoint(t))
	if err != nil {
		t.Fatal(err)
	}
	if c.Numbers != (orglog.Numbers{Rules: 1}) {
		t.Fatalf("the first checkpoint names %+v", c.Numbers)
	}
	if _, out, _ := h.run("", "status"); !strings.Contains(out, "checkpoint names access rules 1, the ones in force") {
		t.Fatalf("status: %s", out)
	}
	h.accessOK("allow", "web", "web-1/pg")
	if _, out, _ := h.run("", "status"); !strings.Contains(out, "checkpoint names access rules 1; in force: access rules 2.") || !strings.Contains(out, "can keep that machine on the older ones") {
		t.Fatalf("status after a change: %s", out)
	}
}

func TestCheckpointNumbersAheadOfThoseInForce(t *testing.T) {
	t.Parallel()
	until := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	force := orglog.Numbers{Rules: 3, Version: 9}
	for _, named := range []orglog.Numbers{{Rules: 4, Version: 9}, {Rules: 3, Version: 10}} {
		if _, err := checkpointNumbers(named, force, until); err == nil || !strings.Contains(err.Error(), "nfltr access allow") || !strings.Contains(err.Error(), "nfltr org delegate") {
			t.Errorf("named %+v, in force %+v: %v, want a problem with the next step", named, force, err)
		}
	}
	line, err := checkpointNumbers(orglog.Numbers{Rules: 2, Version: 9}, force, until)
	if err != nil || !strings.Contains(line, "at most until 2026-12-07T00:00:00Z") {
		t.Errorf("an older one named: %q %v", line, err)
	}
}

// A member shown a checkpoint of newer rules, which the relay's status does
// not carry: nfltr org status names both numbers, exits 1 and says where to
// look, not that the relay could not be read.
func TestMemberStatusSaysItsRulesAreOlder(t *testing.T) {
	t.Parallel()
	h, relay := grantSetup(t)
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	n := relay.policyOf(t).Number
	if _, out, _ := bob.run("", "status"); !strings.Contains(out, fmt.Sprintf("newest signed by the root, as this machine was shown: access rules %d\n", n)) {
		t.Fatalf("a member with the newest rules %d: %s", n, out)
	}
	m, err := orgmachine.Open(filepath.Join(bob.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	cp, err := firstCheckpoint(h.rootKey(t), h.memberLines(t), orglog.Numbers{Rules: n + 1}, h.clock())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.TakeSequenced(h.memberLines(t), cp); err != nil {
		t.Fatal(err)
	}
	code, out, errs := bob.run("", "status")
	if code != 1 || !strings.Contains(out, fmt.Sprintf("this machine was shown: access rules %d\n", n+1)) ||
		!strings.Contains(errs, fmt.Sprintf("carries access rules %d, older than the newest this machine was shown (%d)", n, n+1)) ||
		!strings.Contains(errs, "on the issuer's machine nfltr org status") || strings.Contains(errs, "is not read from the relay") {
		t.Fatalf("a member whose rules are older: exit %d\n%s%s", code, out, errs)
	}
}

// The issuer runs from an old copy, or an admin's key signed a false number:
// nfltr org status on its machine exits with a problem that says what to run.
func TestStatusSaysTheCheckpointIsAhead(t *testing.T) {
	t.Parallel()
	h, _ := grantSetup(t)
	cp, err := firstCheckpoint(h.rootKey(t), h.memberLines(t), orglog.Numbers{Rules: 9}, h.clock())
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	_, problems := checkpointStatus(&out, cp, orglog.Numbers{Rules: 2}, h.clock())
	if len(problems) != 1 || !strings.Contains(problems[0].Error(), "nfltr access allow") || !strings.Contains(out.String(), "checkpoint names access rules 9; in force here: access rules 2") {
		t.Fatalf("problems %v\n%s", problems, out.String())
	}
}

// A member updated before the issuer's machine holds a checkpoint of the
// form before, which it refuses: nfltr org status there says that it admits
// no one and what to update; with a checkpoint it takes it says neither.
func TestMemberStatusSaysTheCheckpointIsRefused(t *testing.T) {
	t.Parallel()
	h, relay := grantSetup(t)
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	const no = "this machine admits no one with the checkpoint it holds"
	if out := bob.ok("status"); strings.Contains(out, no) {
		t.Fatalf("with a good checkpoint: %s", out)
	}
	old := bytes.Replace(h.memberCheckpoint(t), []byte(`"v":2`), []byte(`"v":1`), 1)
	if err := os.WriteFile(filepath.Join(bob.env.dir, "machine", orgid.CheckpointFile), old, 0o600); err != nil {
		t.Fatal(err)
	}
	if out := bob.ok("status"); !strings.Contains(out, no) || !strings.Contains(out, "update nfltr on the organisation's admin machine") {
		t.Fatalf("with one of the form before: %s", out)
	}
}
