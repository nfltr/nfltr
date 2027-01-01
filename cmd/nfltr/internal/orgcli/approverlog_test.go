// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// approverAfterJoin: alice's machine joined, then the root named her an
// approver of web-1/web; her machine runs no agent (nfltr up), so the
// member log it holds is the one it joined with. bob's request is open
// and the relay publishes the log that names alice. The issuer is off, so
// only the direct grant (judged by alice's own machine) can approve.
func approverAfterJoin(t *testing.T) (alice *harness, relay *approveRelay, id string, before []byte) {
	t.Helper()
	ctx, stopIssuer := context.WithCancel(t.Context())
	h, relay := grantSetupIn(t, ctx)
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	alice = h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	before = publishedLog(t, relay)
	joined, err := os.ReadFile(filepath.Join(alice.env.dir, "machine", orgid.LogFile)) // the log alice's machine joined with
	if err != nil {
		t.Fatal(err)
	}
	if code, _, errs := h.access("approvers", "web-1/web", "alice@example.com"); code != 0 {
		t.Fatalf("approvers: %d %s", code, errs)
	}
	code, out, errs := bob.access("request", "web-1/web", "--for", "4h")
	if code != 0 {
		t.Fatalf("request: %d %s", code, errs)
	}
	id = requestID.FindStringSubmatch(out)[1]
	waitFor(t, "the status lists the request", func() bool { _, out, _ := alice.access("grants"); return strings.Contains(out, id) })
	waitFor(t, "the relay publishes the approvers entry", func() bool {
		var msg orgpki.LogMessage
		if json.Unmarshal(publishedLog(t, relay), &msg) != nil {
			return false
		}
		m, err := orgid.Load(filepath.Join(alice.env.dir, "machine")) // in memory only: alice's files stay as they joined
		if err != nil {
			return false
		}
		_, _ = m.Verifier().TakeLog(msg.Lines)
		c, _ := m.Certificate()
		return m.Verifier().CheckApprover(c.Leaf, "machine:web-1", "web", "person:bob@example.com") == nil
	})
	// access grants took the newer log; alice's machine holds the one it
	// joined with again, as one that ran no command since would.
	if err := os.WriteFile(filepath.Join(alice.env.dir, "machine", orgid.LogFile), joined, 0o600); err != nil {
		t.Fatal(err)
	}
	if m, _ := orgid.Load(filepath.Join(alice.env.dir, "machine")); m != nil {
		if c, _ := m.Certificate(); m.Verifier().CheckApprover(c.Leaf, "machine:web-1", "web", "person:bob@example.com") == nil {
			t.Fatal("alice's machine holds the approvers entry already: the test proves nothing")
		}
	}
	stopIssuer()
	return alice, relay, id, before
}

// publishedLog is the member log message the relay serves last.
func publishedLog(t *testing.T, relay *approveRelay) []byte {
	t.Helper()
	relay.moveRelay.mu.Lock()
	defer relay.moveRelay.mu.Unlock()
	for box, envs := range relay.boxes {
		if isLogBox(box) && len(envs) > 0 {
			return envs[len(envs)-1].Payload
		}
	}
	return nil
}

// serveLog makes the relay serve msg as the newest member log message.
func serveLog(t *testing.T, relay *approveRelay, msg []byte) {
	t.Helper()
	relay.moveRelay.mu.Lock()
	defer relay.moveRelay.mu.Unlock()
	for box, envs := range relay.boxes {
		if isLogBox(box) {
			relay.boxes[box] = append(envs, mailboxmsg.Envelope{Seq: uint64(len(envs) + 1), Payload: msg})
			return
		}
	}
	t.Fatal("the relay holds no member log mailbox")
}

// The approver named after her machine joined approves from that machine,
// which runs no agent: access approve takes the relay's member log first.
func TestAccessApproveTakesTheNewestMemberLog(t *testing.T) {
	alice, _, id, _ := approverAfterJoin(t)
	code, out, errs := alice.access("approve", "--yes", "--wait", "1s", id)
	if code != 0 || !strings.Contains(out, "the grant is in the requester's drop box") {
		t.Fatalf("approve by an approver named after the join: %d %q %s", code, out, errs)
	}
}

// A relay withholding the newer log (it serves the one from before the
// approvers entry) admits nothing: alice is refused, and the refusal names
// the command the root runs on the root's machine.
func TestAccessApproveStaleLogRefused(t *testing.T) {
	alice, relay, id, before := approverAfterJoin(t)
	serveLog(t, relay, before)
	code, out, errs := alice.access("approve", "--yes", "--wait", "1s", id)
	if code == 0 || strings.Contains(out, "approved") {
		t.Fatalf("approve on a stale log: %d %q", code, out)
	}
	if !strings.Contains(errs, "on the root's machine run nfltr access approvers web-1/web alice@example.com") || !strings.Contains(errs, "nothing was signed") {
		t.Fatalf("the refusal names no command for the root: %s", errs)
	}
}

// A relay serving a log that does not verify to the root (its genesis
// withheld, an entry forged) is refused before anything is signed.
func TestAccessApproveForgedLogRefused(t *testing.T) {
	alice, relay, id, _ := approverAfterJoin(t)
	var msg orgpki.LogMessage
	if err := json.Unmarshal(publishedLog(t, relay), &msg); err != nil || len(msg.Lines) < 2 {
		t.Fatalf("the published log: %v", err)
	}
	msg.Lines = msg.Lines[1:] // no genesis: nothing pins it to the root
	b, _ := json.Marshal(msg)
	serveLog(t, relay, b)
	code, out, errs := alice.access("approve", "--yes", "--wait", "1s", id)
	if code == 0 || strings.Contains(out, "approved") {
		t.Fatalf("approve on a forged log: %d %q", code, out)
	}
	if !strings.Contains(errs, "does not verify to this organisation's root") || !strings.Contains(errs, "nothing was signed") {
		t.Fatalf("forged log: %s", errs)
	}
}

// offlineLogRelay is a relay whose member log mailbox does not answer.
type offlineLogRelay struct{ *approveRelay }

func (r offlineLogRelay) Pull(ctx context.Context, box string, after uint64, n int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	if isLogBox(box) {
		return nil, "", errors.New("connection refused")
	}
	return r.approveRelay.Pull(ctx, box, after, n, wait)
}

// The log cannot be read: approve says so and what to do, signing nothing.
func TestAccessApproveLogUnreachable(t *testing.T) {
	alice, relay, id, _ := approverAfterJoin(t)
	alice.env.mailbox = func() (orgenrol.Mailbox, error) { return offlineLogRelay{relay}, nil }
	code, out, errs := alice.access("approve", "--yes", "--wait", "1s", id)
	if code == 0 || strings.Contains(out, "approved") {
		t.Fatalf("approve with the log unread: %d %q", code, out)
	}
	if !strings.Contains(errs, "the member log could not be refreshed from the relay") || !strings.Contains(errs, "run it again once the relay answers") {
		t.Fatalf("log unreachable: %s", errs)
	}
}

// The relay holds the second message of the log and has dropped the first:
// approve says that it could not read the log, signing nothing, and never
// takes it for an organisation that publishes none.
func TestAccessApproveLogWithAGapRefused(t *testing.T) {
	t.Parallel()
	alice, relay, id, _ := approverAfterJoin(t)
	var msg orgpki.LogMessage
	if err := json.Unmarshal(publishedLog(t, relay), &msg); err != nil {
		t.Fatal(err)
	}
	parts := orgpki.LogSegments(msg.Lines, msg.Checkpoint, 1)
	if len(parts) < 2 {
		t.Fatalf("the log is in %d messages: too few to check anything", len(parts))
	}
	second, err := json.Marshal(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	relay.moveRelay.mu.Lock()
	for box := range relay.boxes {
		if isLogBox(box) {
			relay.boxes[box] = nil
		}
	}
	relay.moveRelay.mu.Unlock()
	serveLog(t, relay, second)
	code, out, errs := alice.access("approve", "--yes", "--wait", "1s", id)
	if code == 0 || strings.Contains(out, "approved") {
		t.Fatalf("approve on a log with a gap: %d %q", code, out)
	}
	if !strings.Contains(errs, "the member log could not be refreshed from the relay") || !strings.Contains(errs, "has a gap") {
		t.Fatalf("log with a gap: %s", errs)
	}
}

// isLogBox: box is an organisation's member log mailbox (orgpki.MemberLogMailbox).
func isLogBox(box string) bool {
	return strings.HasPrefix(box, "org.") && strings.HasSuffix(box, ".log") && orgpki.MemberLogMailbox(box[4:len(box)-4]) == box
}

// A relay serving the approvers entry signed by a key that is not the
// root's (the same body, the same place in the chain) admits nothing: the
// line is not kept (no entry of the log binds its signer), alice signs
// nothing and is told the relay's log does not verify.
func TestAccessApproveForgedApproversEntryRefused(t *testing.T) {
	alice, relay, id, _ := approverAfterJoin(t)
	var msg orgpki.LogMessage
	if err := json.Unmarshal(publishedLog(t, relay), &msg); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(msg.Lines, func(l []byte) bool { e, err := orglog.Parse(l); return err == nil && e.Op == orglog.OpApprovers })
	if i < 0 {
		t.Fatal("the published log holds no approvers entry")
	}
	e, _ := orglog.Parse(msg.Lines[i])
	_, forger, _ := ed25519.GenerateKey(nil)
	line, err := orgpki.SignLogEntry(forger, e.Org, e.Prev, e.N, e.Op, e.Body, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	msg.Lines = append(slices.Clone(msg.Lines[:i]), line)
	b, _ := json.Marshal(msg)
	serveLog(t, relay, b)
	code, out, errs := alice.access("approve", "--yes", "--wait", "1s", id)
	if code == 0 || strings.Contains(out, "approved") {
		t.Fatalf("approve on a forged approvers entry: %d %q", code, out)
	}
	if !strings.Contains(errs, "the relay's member log does not verify to this organisation's root") || !strings.Contains(errs, "nothing was signed") {
		t.Fatalf("forged approvers entry: %s", errs)
	}
}
