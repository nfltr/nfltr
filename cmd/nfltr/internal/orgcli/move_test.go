// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// moveRelay is the relay's mailboxes as nfltr org move uses them: the move
// mailbox and the CRL broadcast, shared by the old and the new machine.
type moveRelay struct {
	mu    sync.Mutex
	boxes map[string][]mailboxmsg.Envelope
	// crlGate, when set, holds each CRL's append until it is closed: a
	// publish on its way.
	crlGate chan struct{}
}

func (r *moveRelay) Append(ctx context.Context, box string, p []byte, o mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	return r.appendFrom(ctx, "", box, p, o)
}

// appendFrom is Append by sender. The message and its sender land at once,
// as the relay stores them (one INSERT): stamped after the append, a
// message an issuer already read had no sender, and the join was refused.
func (r *moveRelay) appendFrom(ctx context.Context, sender, box string, p []byte, o mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	if r.crlGate != nil && strings.HasSuffix(box, ".crl") {
		select {
		case <-r.crlGate:
		case <-ctx.Done():
			return mailboxclient.Appended{}, ctx.Err()
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if o.ReplaceKey != "" {
		r.boxes[box] = nil
	}
	seq := uint64(len(r.boxes[box]) + 1)
	r.boxes[box] = append(r.boxes[box], mailboxmsg.Envelope{Seq: seq, Sender: sender, Payload: p})
	return mailboxclient.Appended{Seq: seq}, nil
}

func (r *moveRelay) Pull(ctx context.Context, box string, after uint64, _ int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	r.mu.Lock()
	var out []mailboxmsg.Envelope
	for _, e := range r.boxes[box] {
		if e.Seq > after {
			out = append(out, e)
		}
	}
	r.mu.Unlock()
	if len(out) == 0 {
		select {
		case <-ctx.Done():
		case <-time.After(min(wait, 50*time.Millisecond)):
		}
	}
	return out, "owner", nil
}

// holdsCRL reports whether an issuer's CRL reached the relay.
func (r *moveRelay) holdsCRL() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for box, envs := range r.boxes {
		if strings.HasSuffix(box, ".crl") && len(envs) > 0 {
			return true
		}
	}
	return false
}

func (r *moveRelay) Ack(context.Context, string, uint64) error { return nil }

// field is the value after label in a command's output.
func field(t *testing.T, out, label string) string {
	t.Helper()
	for l := range strings.SplitSeq(out, "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == label {
			return f[1]
		}
	}
	t.Fatalf("no %s in %q", label, out)
	return ""
}

// The move through the commands: receive's key, send's fence (the old
// machine refuses every act, sends again, refuses another key), the import
// (the new machine acts), and finish only once the new machine published
// its CRL.
func TestMoveCommands(t *testing.T) {
	relay := &moveRelay{boxes: map[string][]mailboxmsg.Envelope{}}
	old, nw := newHarness(t), newHarness(t)
	for _, h := range []*harness{old, nw} {
		h.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
	}
	root := old.initRoot("--groups", "web", "--recovery-out", filepath.Join(old.tmp, "rec.key"))
	code, out, _ := nw.run("", "move", "receive", "--root", root, "--wait", "100ms")
	if code != 1 {
		t.Fatalf("receive with no bundle: exit %d", code)
	}
	key := strings.Fields(out)[2]
	if _, again, _ := nw.run("", "move", "receive", "--root", root, "--from", os.DevNull); strings.Fields(again)[2] != key {
		t.Fatalf("a second receive made a new key")
	}
	old.ok("move", "send", "--to", key)
	old.ok("move", "send", "--to", key) // again: the same bundle
	if code, _, _ := old.run("", "token", "--name", "web-1", "--group", "web"); code != 1 {
		t.Fatalf("a token after the fence: exit %d, want 1", code)
	}
	// A monitoring script may take the organisation it checks from this line
	// on the machine the issuer moved from.
	if out := old.ok("status"); !strings.Contains(out, "moved to receive key") || !strings.HasPrefix(out, "organisation o-") {
		t.Fatalf("status of the old machine: %q", out)
	}
	if code, _, _ := old.run("", "move", "finish"); code != 1 {
		t.Fatal("finish before the new machine serves")
	}
	if out := nw.ok("move", "receive", "--root", root); !strings.Contains(out, "imported organisation") {
		t.Fatalf("receive: %q", out)
	}
	if code, _, _ := nw.run("", "token", "--name", "web-1", "--group", "web"); code != 1 { // the member log: the moved issuer signs no member in (no root, no member key here)
		t.Fatalf("a code on the moved issuer's machine: exit %d, want 1", code)
	}
	if out := nw.logFile(); !strings.Contains(out, `"act":"moved"`) || !strings.Contains(out, `"act":"arrived"`) {
		t.Fatalf("the new machine's log shows no move: %q", out)
	}
	nw.logLine()
	// The new machine's service publishes its next CRL.
	s, err := orgissuer.Lock(nw.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	der, err := iss.CRL(nw.clock())
	if err != nil {
		t.Fatal(err)
	}
	s.Unlock()
	msg, _ := json.Marshal(orgid.CRLMessage{CRL: der, Issuer: iss.Cert().Raw})
	if _, err := relay.Append(t.Context(), orgid.CRLMailbox(iss.OrgID()), msg, mailboxclient.AppendOptions{ReplaceKey: "current"}); err != nil {
		t.Fatal(err)
	}
	old.ok("move", "finish")
	if _, err := os.Stat(filepath.Join(old.env.dir, orgissuer.IssuerKeyFile)); !os.IsNotExist(err) {
		t.Fatalf("the old issuer key is still there: %v", err)
	}
	if out := old.ok("status"); !strings.Contains(out, "keys: deleted") {
		t.Fatalf("status after finish: %q", out)
	}
}

// A bundle carried as a file (send --out, receive --from).
func TestMoveByFile(t *testing.T) {
	old, nw := newHarness(t), newHarness(t)
	root := old.initRoot("--groups", "web", "--recovery-out", filepath.Join(old.tmp, "rec.key"))
	_, out, _ := nw.run("", "move", "receive", "--root", root, "--from", os.DevNull)
	key := strings.Fields(out)[2]
	file := filepath.Join(old.tmp, "move.bundle")
	if code, _, _ := old.run("", "move", "send", "--to", key, "--out", file); code != 1 {
		t.Fatal("the relay refused the bundle (status's stand-in appends nothing): want exit 1, the file written")
	}
	nw.ok("move", "receive", "--root", root, "--from", file)
	if code, _, _ := nw.run("", "token", "--name", "web-1", "--group", "web"); code != 1 { // the member log: the moved issuer signs no member in (no root, no member key here)
		t.Fatalf("a code on the moved issuer's machine: exit %d, want 1", code)
	}
}

// After a move the root stays on the old machine ("The root
// stays with its owner"): the new machine cannot renew its issuer alone;
// its request, signed on the old machine against the tombstone, installs
// there, by files and by stdin/stdout (the ssh pipe), and
// an answer is taken once.
func TestRemoteIssuerRenewal(t *testing.T) {
	old, nw := newHarness(t), newHarness(t)
	root := old.initRoot("--groups", "web", "--recovery-out", filepath.Join(old.tmp, "rec.key"))
	_, out, _ := nw.run("", "move", "receive", "--root", root, "--from", os.DevNull)
	file := filepath.Join(old.tmp, "move.bundle")
	old.run("", "move", "send", "--to", strings.Fields(out)[2], "--out", file)
	nw.ok("move", "receive", "--root", root, "--from", file)
	if code, _, errs := nw.run("", "issuer", "renew"); code != 1 {
		t.Fatalf("issuer renew without the root: exit %d %s", code, errs)
	}

	nw.setNow(nw.clock().Add(24 * time.Hour))
	old.setNow(nw.clock())
	req, ans := filepath.Join(nw.tmp, "req.json"), filepath.Join(nw.tmp, "ans.json")
	nw.ok("issuer", "renew", "--request-out", req)
	old.ok("issuer", "sign", "--request", req, "--answer-out", ans)
	if out := nw.ok("issuer", "renew", "--answer", ans); !strings.Contains(out, "issuer renewed: groups web, until 2026-12-10") {
		t.Fatalf("renew --answer: %q", out)
	}
	if code, _, _ := nw.run("", "issuer", "renew", "--answer", ans); code != 1 {
		t.Fatal("the same answer installed twice")
	}
	if code, _, errs := old.run("", "issuer", "sign", "--request", req, "--groups", "web,db"); code != 1 || !strings.Contains(errs, "nothing was signed") {
		t.Fatalf("sign with --groups the request does not name: exit %d %s", code, errs)
	}

	nw.setNow(nw.clock().Add(24 * time.Hour))
	old.setNow(nw.clock())
	_, reqOut, _ := nw.run("", "issuer", "renew", "--request-out", "-")
	code, ansOut, errs := old.run(reqOut, "issuer", "sign", "--request", "-")
	if code != 0 {
		t.Fatalf("sign from stdin: %s", errs)
	}
	if code, _, errs := nw.run(ansOut, "issuer", "renew", "--answer", "-"); code != 0 {
		t.Fatalf("renew --answer -: %s", errs)
	}
	nw.logLine()
	if out := nw.logFile(); strings.Count(out, `"root_sig":`) != 2 {
		t.Fatalf("the log has not one root checkpoint per renewal: %q", out)
	}
}

// holdsRelay is moveRelay keeping the relay's holds of shared mailboxes as
// nfltr declares them (nfltr-relay's mailbox.Store.Decide): a holder
// declaration takes a vacant hold and is refused one another machine
// holds; a release gives the caller's own up and changes nothing else.
// Member and undeclared calls are not judged here.
type holdsRelay struct {
	*moveRelay
	mu    sync.Mutex
	holds map[string]string
}

type holdsView struct {
	r              *holdsRelay
	machine, share string
}

func (r *holdsRelay) as(machine string) holdsView { return holdsView{r: r, machine: machine} }

func (r *holdsRelay) holder(box string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.holds[box]
}

func (v holdsView) Declare(share string) orgenrol.Mailbox { v.share = share; return v }

func (v holdsView) decide(box string) error {
	v.r.mu.Lock()
	defer v.r.mu.Unlock()
	switch h := v.r.holds[box]; v.share {
	case orgenrol.ShareRelease:
		if h == v.machine {
			delete(v.r.holds, box)
		}
	case mailboxclient.ShareHolder:
		if h != "" && h != v.machine {
			return fmt.Errorf("mailbox %q is a broadcast another machine holds", box)
		}
		v.r.holds[box] = v.machine
	}
	return nil
}

func (v holdsView) Append(ctx context.Context, box string, p []byte, o mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	if err := v.decide(box); err != nil {
		return mailboxclient.Appended{}, err
	}
	return v.r.moveRelay.Append(ctx, box, p, o)
}

func (v holdsView) Pull(ctx context.Context, box string, after uint64, max int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	if err := v.decide(box); err != nil {
		return nil, "", err
	}
	return v.r.moveRelay.Pull(ctx, box, after, max, wait)
}

func (v holdsView) Ack(ctx context.Context, box string, through uint64) error {
	return v.decide(box)
}

// serve runs the issuer service of h's directory on view until it stops;
// the test's cleanup waits for it.
func serve(t *testing.T, h *harness, view holdsView) <-chan error {
	t.Helper()
	done, exited := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(exited)
		done <- orgenrol.Service{Mailbox: transportcli.DeclareOrg(view, mailboxclient.ShareHolder), Dir: h.env.dir,
			Logger: slog.New(slog.DiscardHandler), Now: func() time.Time { return h.clock() }, Wait: 20 * time.Millisecond}.Run(t.Context())
	}()
	t.Cleanup(func() { <-exited }) // before TempDir's cleanup removes the issuer's directory (approveOnGroups)
	return done
}

// TestMoveHandsTheHoldsOver (relay spec/orgmove/OrgHolds.tla OldCannotWrite,
// MoveCompletes; the 2026-11-15 production move): the old machine's
// issuer holds the organisation's mailboxes; move send, once its service
// stopped at the fence, gives them up; the new machine's service takes
// them and publishes; the old machine is then refused, and finish runs.
// Before: the holds stayed with the old machine and the new issuer was
// refused every write.
func TestMoveHandsTheHoldsOver(t *testing.T) {
	relay := &holdsRelay{moveRelay: &moveRelay{boxes: map[string][]mailboxmsg.Envelope{}}, holds: map[string]string{}}
	old, nw := newHarness(t), newHarness(t)
	old.env.mailbox = func() (orgenrol.Mailbox, error) { return relay.as("mac"), nil }
	nw.env.mailbox = func() (orgenrol.Mailbox, error) { return relay.as("vm"), nil }
	root := old.initRoot("--groups", "web", "--recovery-out", filepath.Join(old.tmp, "rec.key"))
	_, st, _ := old.run("", "status") // exit 1: nothing serves it yet
	org := field(t, st, "organisation")
	oldDone := serve(t, old, relay.as("mac"))
	for _, box := range []string{orgid.CRLMailbox(org), orgpki.RootMailbox(org), orgpki.EnrolMailbox(org)} {
		waitFor(t, "the old issuer holds "+box, func() bool { return relay.holder(box) == "mac" })
	}
	_, out, _ := nw.run("", "move", "receive", "--root", root, "--from", os.DevNull)
	key := strings.Fields(out)[2]
	if out := old.ok("move", "send", "--to", key); !strings.Contains(out, "gave up this machine's holds") {
		t.Fatalf("send: %q", out)
	}
	if err := <-oldDone; !errors.Is(err, orgpki.ErrMoved) {
		t.Fatalf("the old service: %v, want ErrMoved", err)
	}
	for _, box := range []string{orgid.CRLMailbox(org), orgpki.RootMailbox(org), orgpki.AnswersMailbox(org), orgpki.EnrolMailbox(org)} {
		if h := relay.holder(box); h != "" {
			t.Fatalf("%s held by %q after send", box, h)
		}
	}
	nw.ok("move", "receive", "--root", root)
	nw.setNow(nw.clock().Add(orgpki.CRLLife * 5 / 6)) // the fence's CRL past its re-sign age, not lapsed (a third of its life left for an hour-long CRL, an hour old for a day-long one): the new issuer signs the next
	serve(t, nw, relay.as("vm"))
	waitFor(t, "the new issuer takes the holds", func() bool {
		return relay.holder(orgid.CRLMailbox(org)) == "vm" && relay.holder(orgpki.EnrolMailbox(org)) == "vm"
	})
	if _, err := transportcli.DeclareOrg(relay.as("mac"), mailboxclient.ShareHolder).Append(t.Context(), orgid.CRLMailbox(org), []byte("old"), mailboxclient.AppendOptions{ReplaceKey: "current"}); err == nil {
		t.Fatal("the old machine wrote the CRL after the new one took it")
	}
	waitFor(t, "finish once the new issuer's CRL past the fence is published", func() bool {
		code, _, _ := old.run("", "move", "finish")
		return code == 0
	})
}

// waitFor polls cond until it holds; the bound is only against a hang.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := stalltest.NewDeadline(10 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
		if end.Passed() {
			t.Fatalf("%s: not within 10s", what)
		}
	}
}

// TestMoveSendWaitsForTheService (OrgHolds.tla Lock, mutant
// old-keeps-writing): while a service still holds the serve lock (it has
// not seen the fence), send gives nothing up and sends nothing; once it
// stopped, send run again releases and sends.
func TestMoveSendWaitsForTheService(t *testing.T) {
	relay := &holdsRelay{moveRelay: &moveRelay{boxes: map[string][]mailboxmsg.Envelope{}}, holds: map[string]string{}}
	old, nw := newHarness(t), newHarness(t)
	old.env.mailbox = func() (orgenrol.Mailbox, error) { return relay.as("mac"), nil }
	old.env.serveWait = 100 * time.Millisecond
	root := old.initRoot("--groups", "web", "--recovery-out", filepath.Join(old.tmp, "rec.key"))
	_, st, _ := old.run("", "status") // exit 1: nothing serves it yet
	org := field(t, st, "organisation")
	relay.holds[orgid.CRLMailbox(org)] = "mac"
	_, out, _ := nw.run("", "move", "receive", "--root", root, "--from", os.DevNull)
	key := strings.Fields(out)[2]
	unlock, err := orgenrol.HoldServeLock(t.Context(), old.env.dir) // a service that has not stopped
	if err != nil {
		t.Fatal(err)
	}
	if code, _, errs := old.run("", "move", "send", "--to", key); code != 1 || !strings.Contains(errs, "still serves") {
		t.Fatalf("send while a service serves: exit %d: %s", code, errs)
	}
	if h := relay.holder(orgid.CRLMailbox(org)); h != "mac" || len(relay.boxes) != 0 {
		t.Fatalf("send gave the hold up (%q) or sent the bundle while the service ran", h)
	}
	unlock()
	old.ok("move", "send", "--to", key)
	if h := relay.holder(orgid.CRLMailbox(org)); h != "" {
		t.Fatalf("the CRL still held by %q", h)
	}
}

// Without --root a member's machine takes its own organisation's issuer only:
// it checks the bundle against the root it holds.
func TestMoveReceiveChecksTheRootAMemberHolds(t *testing.T) {
	t.Parallel()
	_, ana, _ := leaver(t)
	other := newHarness(t)
	other.env.mailbox = func() (orgenrol.Mailbox, error) {
		return &moveRelay{boxes: map[string][]mailboxmsg.Envelope{}}, nil
	}
	root := other.initRoot("--groups", "web", "--recovery-out", filepath.Join(other.tmp, "rec.key"))
	k, err := orgissuer.LoadReceiveKey(filepath.Join(ana.confDir(), orgissuer.ReceiveKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(other.tmp, "bundle")
	other.ok("move", "send", "--to", orgissuer.ReceiveKey{Pub: k.PublicKey()}.String(), "--out", file)
	ana.stdout, ana.stderr = io.Discard, io.Discard
	if err := moveReceive([]string{"--from", file}, ana); err == nil || !strings.Contains(err.Error(), "of root "+root+", not of the root sha256:") {
		t.Fatalf("a member's machine and another organisation's issuer: %v, want it refused by its root", err)
	}
}
