// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

// A fleet's renewals through the relay's bounded mailboxes
// (spec/enrol/Answers.tla), and a member log longer than one message.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// TestFleetRenewsAfterAnIssuerOutage (Answers.tla AnsweredWhileUp): five
// times as many machines as the relay's mailboxes hold messages have their
// certificates come due while the issuer is off, and every one is renewed
// within minutes of its return, though as many as a mailbox holds asked and
// then went off (mutant renewal-answer-kept-an-hour). An answer kept an hour for all (the design
// before: mutant answers-broadcast) renews one mailbox-full an hour, and a
// request left in the drop box for each try (mutant
// renewal-requests-pile-up) fills that one with requests nobody waits for.
func TestFleetRenewsAfterAnIssuerOutage(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const machines, room = 20, 4
		f := &fleet{relay: newRelay(), org: newOrg(t, time.Now()), ctx: t.Context()}
		f.relay.now = time.Now
		serve := func(d time.Duration) (stop func()) {
			ctx, cancel := context.WithCancel(f.ctx)
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = Service{Mailbox: f.relay, Dir: f.org.dir, Logger: quiet(), Wait: d, noWatch: true}.Run(ctx)
			}()
			return func() { cancel(); <-done }
		}
		stop := serve(time.Second)
		ms := make([]*orgmachine.Machine, machines+room) // the last ones go off
		for i := range ms {
			name := fmt.Sprintf("web%d", i)
			dir := filepath.Join(t.TempDir(), name)
			_, err := Join(f.ctx, as{f.relay, "m-" + name}, dir, f.org.pins, f.org.token(t, name, time.Now()), hang, time.Now)
			check(t, err)
			ms[i], err = orgmachine.Open(dir)
			check(t, err)
		}
		stop()
		f.relay.mu.Lock()
		f.relay.max = room
		f.relay.mu.Unlock()
		time.Sleep(orgpki.MachineLife * 3 / 4) // every certificate is due
		before := make([]string, machines)
		for i, m := range ms[machines:] {
			k := Keeper{Mailbox: as{f.relay, fmt.Sprintf("m-web%d", machines+i)}, Machine: m, Logger: quiet(), AnswerWait: time.Second, RenewOnly: true}
			if err := k.Renew(f.ctx); !errors.Is(err, ErrNoAnswer) {
				t.Fatalf("a renewal with the issuer off: %v", err)
			}
		}
		ms = ms[:machines]
		for i, m := range ms {
			before[i] = serial(m)
			keep(t, f.ctx, Keeper{Mailbox: as{f.relay, fmt.Sprintf("m-web%d", i)}, Machine: m, Logger: quiet(), RenewOnly: true})
		}
		time.Sleep(answerTTL / 2) // each asks again and again; the requests of those that went off are still there
		defer serve(0)()
		time.Sleep(3 * FollowEvery) // the longest wait between two tries, and one more
		synctest.Wait()
		waiting := 0
		for i, m := range ms {
			if serial(m) == before[i] {
				waiting++
			}
		}
		if waiting > 0 {
			t.Errorf("%d of %d machines not renewed %s after the issuer's return", waiting, machines, 3*FollowEvery)
		}
	})
}

// TestRenewalLeavesOneRequest: a machine that asks again and again while the
// issuer is off holds one request in the drop box, its newest; another
// machine's stays beside it.
func TestRenewalLeavesOneRequest(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		relay := newRelay()
		for _, r := range []struct{ id, cert string }{{"1", "a"}, {"2", "a"}, {"3", "b"}, {"4", "a"}} {
			req := orgpki.Request{ID: r.id, Renew: &orgpki.RenewRequest{Cert: []byte(r.cert)}}
			if _, err := exchange(t.Context(), relay, "o-x", req, time.Second); !errors.Is(err, ErrNoAnswer) {
				t.Fatal(err)
			}
		}
		var ids []string
		for _, e := range relay.boxes[orgpki.EnrolMailbox("o-x")] {
			var req orgpki.Request
			check(t, json.Unmarshal(e.Payload, &req))
			ids = append(ids, req.ID)
		}
		if !slices.Equal(ids, []string{"3", "4"}) {
			t.Fatalf("the drop box holds requests %v, want 3 and 4", ids)
		}
	})
}

// TestRenewalAnswerNamesTheLogsHead: a renewal's answer carries the
// certificate and the log's head, no log; a keeper that follows nothing and
// is behind that head reads the log and takes it.
func TestRenewalAnswerNamesTheLogsHead(t *testing.T) {
	t.Parallel()
	f := newLogFleet(t)
	dir := filepath.Join(t.TempDir(), "machine")
	_, err := JoinByCode(f.ctx, f.relay, dir, f.org.pins, f.org.id, f.code(t, "db"), "db-1", hang, f.clk.Now)
	check(t, err)
	m, err := orgmachine.Open(dir)
	check(t, err)
	log, err := ReadLog(f.ctx, f.relay, f.org.id, f.org.rootKey.Public(), 0)
	check(t, err)
	f.append(t, log, orglog.OpPersonAdd, orglog.PersonAdd{Email: "ana@example.com"})
	_, n := log.Head()
	if held := m.Verifier().Gossip(nil).N; held >= n {
		t.Fatalf("the machine holds %d entries of %d: it is not behind, so this test checks nothing", held, n)
	}
	f.clk.Add(orgpki.MachineLife * 3 / 4)
	k := Keeper{Mailbox: f.relay, Machine: m, Logger: quiet(), Now: f.clk.Now, AnswerWait: hang, RenewOnly: true}
	check(t, k.Renew(f.ctx))
	if held := m.Verifier().Gossip(nil).N; held != n {
		t.Errorf("after the renewal the machine's chain has %d entries, want %d", held, n)
	}
	f.relay.mu.Lock()
	defer f.relay.mu.Unlock()
	envs := f.relay.boxes[orgpki.AnswersMailbox(f.org.id)]
	last := envs[len(envs)-1]
	if !strings.HasPrefix(last.ReplaceKey, "renew-") || bytes.Contains(last.Payload, []byte("member_log")) || !bytes.Contains(last.Payload, []byte(`"head"`)) {
		t.Errorf("the renewal's answer (%q) carries the log, or not its head: %.300s", last.ReplaceKey, last.Payload)
	}
}

// TestLongLogInSegments: a log longer than one message is published in
// several, of which an appended entry changes the last alone; a machine
// joins under an answer that names only its head, holds all of it, and its
// keeper follows an entry that comes after; a restore reads all of it, or
// is told that a message is missing.
func TestLongLogInSegments(t *testing.T) {
	t.Parallel()
	f := newLogFleetWith(t, func(f *logFleet) { f.segment, f.answerLog = 700, 1 })
	for i := range 6 {
		f.append(t, f.log, orglog.OpPersonAdd, orglog.PersonAdd{Email: fmt.Sprintf("p%d@example.com", i)})
	}
	box := orgpki.MemberLogMailbox(f.org.id)
	dir := filepath.Join(t.TempDir(), "machine")
	_, err := JoinByCode(f.ctx, f.relay, dir, f.org.pins, f.org.id, f.code(t, "db"), "db-1", hang, f.clk.Now)
	check(t, err)
	m, err := orgmachine.Open(dir)
	check(t, err)
	log, cp, err := ReadLogCheckpoint(f.ctx, f.relay, f.org.id, f.org.rootKey.Public(), 0)
	check(t, err)
	if _, n := log.Head(); m.Verifier().Gossip(nil).N != n || cp == nil {
		t.Fatalf("the machine joined with %d entries of %d (checkpoint %d bytes)", m.Verifier().Gossip(nil).N, n, len(cp))
	}
	seqs := func() (out []uint64) {
		f.relay.mu.Lock()
		defer f.relay.mu.Unlock()
		for _, e := range f.relay.boxes[box] {
			out = append(out, e.Seq)
		}
		return out
	}
	was := seqs()
	if len(was) < 3 {
		t.Fatalf("the log is in %d messages: too few to check anything", len(was))
	}
	pub, err := Published(f.ctx, f.relay, f.org.root(t), f.clk.Now()) // what a restore of the issuer reads
	check(t, err)
	if _, n := log.Head(); uint64(len(pub.Log)) != n {
		t.Errorf("a restore reads %d entries of the published log, want %d", len(pub.Log), n)
	}
	keep(t, f.ctx, Keeper{Mailbox: f.relay, Machine: m, Logger: quiet(), Now: f.clk.Now, AnswerWait: hang})
	f.append(t, log, orglog.OpPersonAdd, orglog.PersonAdd{Email: "last@example.com"})
	_, n := log.Head()
	eventually(t, "the keeper follows the segment that changed", func() bool { return m.Verifier().Gossip(nil).N == n })
	if now := seqs(); !slices.Equal(now[:len(was)-1], was[:len(was)-1]) {
		t.Errorf("one more entry: messages %v became %v; the full ones are sent again", was, now)
	}
	f.relay.mu.Lock()
	f.relay.boxes[box] = slices.Delete(f.relay.boxes[box], 1, 2) // the relay dropped the second: a week since it was published
	f.relay.mu.Unlock()
	if pub, err = Published(f.ctx, f.relay, f.org.root(t), f.clk.Now()); err == nil || !strings.Contains(err.Error(), "the member log has a gap") || pub.Log != nil || pub.CRL == nil {
		t.Errorf("with a message missing a restore reads %d entries and a CRL of %d bytes, %v; want the gap named, no log and the CRL", len(pub.Log), len(pub.CRL), err)
	}
}

// TestLogTheRelayRefusesHoldsNoCRLBack: while the relay takes no member log
// the issuer still publishes its revocation list.
func TestLogTheRelayRefusesHoldsNoCRLBack(t *testing.T) {
	t.Parallel()
	f := newLogFleet(t)
	f.relay.mu.Lock()
	f.relay.fail = func(box string) error {
		if box == orgpki.MemberLogMailbox(f.org.id) {
			return &mailboxclient.Error{HTTPStatus: 413, Message: "the payload is too large"}
		}
		return nil
	}
	was := f.relay.seq[orgid.CRLMailbox(f.org.id)]
	f.relay.mu.Unlock()
	f.append(t, f.log, orglog.OpPersonAdd, orglog.PersonAdd{Email: "ana@example.com"}) // the log changed
	f.clk.Add(orgpki.CRLEvery)                                                         // and a revocation list is due
	eventually(t, "the revocation list published", func() bool {
		f.relay.mu.Lock()
		defer f.relay.mu.Unlock()
		return f.relay.seq[orgid.CRLMailbox(f.org.id)] > was
	})
}
