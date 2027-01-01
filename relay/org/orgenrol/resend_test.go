// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"

	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// cutMailbox answers the first n appends with err (a relay draining or
// restarting cuts the post), then passes them on.
// took: the relay took each cut post before the cut (the answer lost).
type cutMailbox struct {
	*relay
	n, appends int
	err        error
	took       bool
}

func (c *cutMailbox) Append(ctx context.Context, box string, p []byte, o mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	c.appends++
	if c.appends <= c.n {
		if c.took {
			_, _ = c.relay.Append(ctx, box, p, o)
		}
		return mailboxclient.Appended{}, c.err
	}
	return c.relay.Append(ctx, box, p, o)
}

// answered puts the issuer's answer to id in o-x's answers.
func answered(t *testing.T, r *relay, id string) {
	t.Helper()
	b, err := json.Marshal(orgpki.Answer{ID: id})
	check(t, err)
	_, err = r.Append(context.Background(), orgpki.AnswersMailbox("o-x"), b, mailboxclient.AppendOptions{})
	check(t, err)
}

// A request post cut by a 503 (the relay draining) is
// posted again until the relay takes it, and the drop box holds it once.
func TestExchangeResendsAPostCutBy503(t *testing.T) {
	for _, status := range []int{502, 503, 504} {
		r := newRelay()
		answered(t, r, "r1")
		mb := &cutMailbox{relay: r, n: 3, err: &mailboxclient.Error{HTTPStatus: status, Message: "reach changed"}}
		if _, err := exchange(context.Background(), mb, "o-x", orgpki.Request{ID: "r1"}, hang); err != nil {
			t.Fatalf("HTTP %d three times, then taken: %v, want the answer", status, err)
		}
		if mb.appends != 4 {
			t.Fatalf("HTTP %d: %d posts, want 4", status, mb.appends)
		}
		if got := len(r.boxes[orgpki.EnrolMailbox("o-x")]); got != 1 {
			t.Fatalf("HTTP %d: the drop box holds %d requests, want 1", status, got)
		}
	}
}

// A refusal that posting again cannot change fails at once, unposted.
func TestExchangeDoesNotResendARefusal(t *testing.T) {
	for _, err := range []error{
		&mailboxclient.Error{HTTPStatus: 400, Message: "bad"},
		&mailboxclient.Error{HTTPStatus: 403, Message: "forbidden"},
		&mailboxclient.Error{HTTPStatus: 429, Reason: mailboxclient.ReasonMailboxFull, Message: "full"},
	} {
		r := newRelay()
		mb := &cutMailbox{relay: r, n: 1, err: err}
		if _, got := exchange(context.Background(), mb, "o-x", orgpki.Request{ID: "r1"}, hang); !errors.Is(got, err) {
			t.Fatalf("%v: %v, want it at once", err, got)
		}
		if mb.appends != 1 {
			t.Fatalf("%v: %d posts, want 1", err, mb.appends)
		}
	}
}

// Resending stays within the caller's deadline: a relay that keeps
// answering 503 fails the exchange when the caller's context ends.
func TestExchangeResendStopsAtTheDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	mb := &cutMailbox{relay: newRelay(), n: 1 << 30, err: &mailboxclient.Error{HTTPStatus: 503, Message: "draining"}}
	start := stalltest.Start(t)
	_, err := exchange(ctx, mb, "o-x", orgpki.Request{ID: "r1"}, hang)
	if err == nil || start.Ran() > 2*time.Second {
		t.Fatalf("a relay answering 503 for ever: %v after %s, want an error near the deadline", err, start.Ran())
	}
	var me *mailboxclient.Error
	if !errors.As(err, &me) || me.HTTPStatus != 503 {
		t.Fatalf("error %v, want the last 503", err)
	}
}

// cutStatus answers the first n status puts with err, then keeps them.
type cutStatus struct {
	*cutMailbox
	n, puts int
}

func (c *cutStatus) PutOrgStatus(ctx context.Context, orgID string, msg []byte) error {
	c.puts++
	if c.puts <= c.n {
		return c.err
	}
	return copyRelay{c.relay}.PutOrgStatus(ctx, orgID, msg)
}

// The issuer's own posts (an answer, a published message, the status
// copy) cut by 502/503/504 are posted again until the relay takes them,
// with one effect also when the relay took the cut post; a refusal is
// posted once (an earlier version left the issuer's posts unresent).
func TestIssuerResendsAPostCutBy503(t *testing.T) {
	answerOnce := func(mb *cutMailbox, f *fleet) error {
		req, err := json.Marshal(orgpki.Request{ID: "a-1", Audit: &orgpki.AuditRequest{}})
		check(t, err)
		s := &service{Service: Service{Mailbox: mb, Dir: f.org.dir}, org: f.org.id}
		_, err = s.answer(f.ctx, mailboxmsg.Envelope{Payload: req, Sender: orgpki.OrgSenderPrefix + "o-v"}, f.clk.Now())
		return err
	}
	for _, status := range []int{502, 503, 504} {
		for _, took := range []bool{false, true} {
			if err := stalltest.Try(t, func() error { // the issuer posts again for serveWait
				f := newFleet(t)
				mb := &cutMailbox{relay: f.relay, n: 3, err: &mailboxclient.Error{HTTPStatus: status, Message: "draining"}, took: took}
				if err := answerOnce(mb, f); err != nil {
					return fmt.Errorf("answer: %w", err)
				}
				if n := len(answersIn(t, f, orgpki.VendorAnswersMailbox(f.org.id, "o-v"))); mb.appends != 4 || n != 1 {
					return fmt.Errorf("answer: %d posts, %d answers; want 4, 1", mb.appends, n)
				}
				mb = &cutMailbox{relay: f.relay, n: 3, err: &mailboxclient.Error{HTTPStatus: status, Message: "draining"}, took: took}
				s := &service{Service: Service{Mailbox: mb}, org: f.org.id}
				if err := s.publish(f.ctx, "pub-box", map[string]int{"v": 1}); err != nil || mb.appends != 4 || len(f.relay.boxes["pub-box"]) != 1 {
					return fmt.Errorf("publish: %w, %d posts, %d held; want 4, 1", err, mb.appends, len(f.relay.boxes["pub-box"]))
				}
				return nil
			}); err != nil {
				t.Fatalf("HTTP %d three times (took %v): %v", status, took, err)
			}
		}
	}
	if err := stalltest.Try(t, func() error { // putStatus posts again for serveWait
		f := newFleet(t)
		cs := &cutStatus{cutMailbox: &cutMailbox{relay: f.relay, err: &mailboxclient.Error{HTTPStatus: 503, Message: "draining"}}, n: 3}
		s := &service{Service: Service{Mailbox: cs, Dir: f.org.dir, Logger: quiet()}, org: f.org.id}
		s.putStatus(f.ctx, f.clk.Now(), true)
		if cs.puts != 4 || f.status(t) == nil {
			return fmt.Errorf("%d puts, held %v; want 4, held", cs.puts, f.status(t) != nil)
		}
		return nil
	}); err != nil {
		t.Fatalf("status put, HTTP 503 three times: %v", err)
	}
}

// A refusal of an issuer's post fails at once, posted once.
func TestIssuerDoesNotResendARefusal(t *testing.T) {
	for _, err := range []error{
		&mailboxclient.Error{HTTPStatus: 400, Message: "bad"},
		&mailboxclient.Error{HTTPStatus: 403, Message: "forbidden"},
		&mailboxclient.Error{HTTPStatus: 429, Reason: mailboxclient.ReasonMailboxFull, Message: "full"},
	} {
		f := newFleet(t)
		mb := &cutMailbox{relay: f.relay, n: 1, err: err}
		s := &service{Service: Service{Mailbox: mb}, org: f.org.id}
		if got := s.publish(f.ctx, "pub-box", map[string]int{"v": 1}); !errors.Is(got, err) || mb.appends != 1 {
			t.Fatalf("publish, %v: %v after %d posts, want it at once", err, got, mb.appends)
		}
		cs := &cutStatus{cutMailbox: mb, n: 1}
		s = &service{Service: Service{Mailbox: cs, Dir: f.org.dir, Logger: quiet()}, org: f.org.id}
		s.putStatus(f.ctx, f.clk.Now(), true)
		if cs.puts != 1 {
			t.Fatalf("status put, %v: %d puts, want 1", err, cs.puts)
		}
	}
}
