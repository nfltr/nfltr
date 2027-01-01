// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/appenrol/idptest"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// ruleless is the relay, gone as soon as the root's rules are posted: an
// invite signed before them stands.
type ruleless struct{ *approveRelay }

var errRelayGone = errors.New("the relay is gone")

func (r ruleless) Append(ctx context.Context, box string, p []byte, o mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	var req orgpki.Request
	if json.Unmarshal(p, &req) == nil && req.Policy != nil {
		return mailboxclient.Appended{}, errRelayGone
	}
	return r.approveRelay.Append(ctx, box, p, o)
}

// An invite the issuer took, whose rule then was not: the command fails,
// and still shows the invite, which a person can join by, with one line
// that says what did not happen and the commands that finish it; those
// commands do. The same with the organisation's first rule ended by the
// invite, and with the invite written to a file.
func TestInviteIsShownWhenItsRuleIsNotSent(t *testing.T) {
	t.Parallel()
	h, r, _, _ := approveOnGroups(t, newHarness(t), "all,web")
	idp := idptest.New("ana@example.com")
	t.Cleanup(idp.Close)
	h.ok("sso", "add", "--id", "idp", "--issuer", idp.URL, "--client-id", "nfltr-cli", "--groups", "all")
	up := h.env.mailbox
	down := func() (orgenrol.Mailbox, error) { return ruleless{r}, nil }
	line := func(errs, who string) string {
		t.Helper()
		_, l, ok := strings.Cut(errs, "nfltr people invite: ")
		if l = strings.TrimSpace(l); !ok || strings.Contains(l, "\n") || !strings.Contains(l, who) || !strings.Contains(l, errRelayGone.Error()) {
			t.Fatalf("want one line saying what did not happen to %s and why:\n%s", who, errs)
		}
		return l
	}
	allow := func(who, place string) {
		t.Helper()
		h.env.mailbox = up
		h.env.confirm = func(string) (bool, error) { return true, nil }
		h.accessOK("allow", who, place)
	}

	h.env.mailbox = down
	code, invite, errs := h.people("invite", "ana@example.com", "--allow", "web-1/*")
	if _, err := parseInviteBundle([]byte(invite)); code != 1 || err != nil {
		t.Fatalf("the rule not sent: exit %d, the invite %q (%v)\n%s", code, invite, err, errs)
	}
	if l := line(errs, "ana@example.com"); !strings.HasSuffix(l, "to finish, run: nfltr access allow ana@example.com 'web-1/*'") {
		t.Fatalf("the finishing command: %s", l)
	}
	allow("ana@example.com", "web-1/*")
	if code, _, errs := join(h.device(t), invite, "--invite-file", "-"); code != 0 {
		t.Fatalf("a join by the invite: %d %s", code, errs)
	}

	h.env.mailbox, h.env.tty = down, func() bool { return true }
	file := filepath.Join(h.tmp, "kim.invite")
	code, out, errs := h.people("invite", "kim@example.com", "--allow", "web-1/pg", "--out", file)
	text, err := os.ReadFile(file)
	if err != nil || code != 1 || !strings.Contains(out, "the invite is in "+file) {
		t.Fatalf("--out: exit %d %q, the file: %v\n%s", code, out, err, errs)
	}
	if _, err := parseInviteBundle(text); err != nil {
		t.Fatalf("the file holds %q: %v", text, err)
	}
	if l := line(errs, "kim@example.com"); !strings.HasSuffix(l, "to finish, run: nfltr access allow kim@example.com web-1/pg, then nfltr access remove all 'all/*'") || !strings.Contains(l, "every machine may still use every service") {
		t.Fatalf("the first rule stays: %s", l)
	}
	allow("kim@example.com", "web-1/pg")
	h.accessOK("remove", "all", "all/*")
	waitFor(t, "the finished rules", func() bool {
		p := r.policyOf(t).Rules
		return len(p) == 2 && p[1] == orgid.Rule{Who: "person:kim@example.com", Where: "machine:web-1", Service: "pg"}
	})
}

// An invite its file could not take is shown on the terminal: it is made,
// and shown nowhere else.
func TestInviteIsShownWhenItsFileIsNotWritten(t *testing.T) {
	t.Parallel()
	h, _ := peopleSetup(t, "ana@example.com")
	file := filepath.Join(h.tmp, "none", "ana.invite")
	code, invite, errs := h.people("invite", "ana@example.com", "--allow", "web-1/pg", "--out", file)
	if _, err := parseInviteBundle([]byte(invite)); code != 1 || err != nil || !strings.Contains(errs, file) {
		t.Fatalf("exit %d, the invite %q (%v)\n%s", code, invite, err, errs)
	}
	if !strings.Contains(errs, "The rule is signed.") {
		t.Fatalf("the rule went with the file:\n%s", errs)
	}
}
