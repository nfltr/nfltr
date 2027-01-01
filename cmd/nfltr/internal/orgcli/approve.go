// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr access approve: on the root's machine, the owner's wishes from the
// dashboard. A wish commits nothing (the relay could make any). One that
// changes people or machines is a request that lives 5 min: this machine says
// what it changes from the organisation it verified itself, signs that and
// nothing else, and reports the result (approveRequest, request.go;
// nfltr-relay's spec/PeopleRequest.tla). A renew wish is the issuer's renewal
// under one approval (approveRenew; relay spec/orgmove/OrgDash.tla I6
// OneTouchRenew).

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

const approveUsage = "usage: nfltr access approve|deny [<wish id>]"

// statusReader is the relay's status copy (mailboxclient.Client).
type statusReader interface {
	OrgStatus(ctx context.Context, orgID string) ([]byte, error)
}

// wishRelay is the relay's status copy and wishes (mailboxclient.Client).
type wishRelay interface {
	statusReader
	OrgWishes(ctx context.Context, orgID string) ([]mailboxclient.OrgWish, error)
	DropOrgWish(ctx context.Context, orgID, id string) error
}

// wishArgs are cmdApproveWish's arguments for `nfltr access approve|deny
// args`: deny declines; --yes is the grant path's only.
func wishArgs(args []string, act string) []string {
	out := slices.DeleteFunc(slices.Clone(args), func(a string) bool { return a == "--yes" || a == "-yes" })
	if act == orgpki.GrantDeny {
		out = append([]string{"--decline"}, out...)
	}
	return out
}

// cmdApproveWish approves or declines the dashboard's wishes on the
// root's machine (access approve|deny with a wish id; with none, approve
// lists them).
func cmdApproveWish(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr access approve|deny", flag.ContinueOnError)
	decline := fs.Bool("decline", false, "drop the wish, signing nothing")
	wait := fs.Duration("wait", orgenrol.AnswerWait, "how long to wait for the issuer (nfltr up) to install the renewal")
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	if fs.NArg() > 1 || (*decline && fs.NArg() != 1) {
		return usageError{errors.New(approveUsage)}
	}
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return err
	}
	lines, err := s.Lines()
	s.Unlock()
	if err != nil {
		return err
	}
	pins, err := orgpki.ReadPins(lines)
	if err != nil {
		return err
	}
	mb, err := e.mailbox()
	if err != nil {
		return err
	}
	wr, ok := mb.(wishRelay)
	if !ok {
		return errors.New("this relay client keeps no organisation wishes")
	}
	ctx, cancel := context.WithTimeout(context.Background(), *wait+30*time.Second)
	defer cancel()
	wishes, err := wr.OrgWishes(ctx, pins.OrgID)
	if err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return listWishes(e, pins.OrgID, wishes)
	}
	var w *mailboxclient.OrgWish
	for i := range wishes {
		if wishes[i].ID == fs.Arg(0) {
			w = &wishes[i]
		}
	}
	if w == nil {
		return fmt.Errorf("no pending wish %s of organisation %s (nfltr access approve lists them)", fs.Arg(0), pins.OrgID)
	}
	if w.Act != mailboxclient.ActRenew {
		rr, ok := wr.(requestRelay)
		if !ok {
			return errors.New("this relay client reports no request results")
		}
		return approveRequest(ctx, e, rr, pins.OrgID, *w, *decline)
	}
	if *decline {
		if err := wr.DropOrgWish(ctx, pins.OrgID, w.ID); err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "declined %s: nothing was signed\n", w.ID)
		return nil
	}
	// A group is a plain word: a wish naming one that a terminal would not
	// show as it is (termtext.Safe) is not acted on, so nothing below prints
	// or signs the relay's raw text.
	for _, f := range w.Groups {
		if termtext.Safe(f) != f {
			return fmt.Errorf("wish %s names %s, which no group is written as: the relay holding the wishes made it; nfltr access deny %s drops it; nothing was signed", w.ID, termtext.Quote(f), w.ID)
		}
	}
	return approveRenew(ctx, e, wr, mb, pins, *w, *wait)
}

// verifiedStatus is the organisation's status the relay holds, verified
// under the pinned root (BIND:dash.statussig) and of this organisation
// (BIND:dash.org: another organisation's is refused).
func verifiedStatus(ctx context.Context, wr statusReader, pins orgpki.Pins) (orgpki.Status, error) {
	data, err := wr.OrgStatus(ctx, pins.OrgID)
	if err != nil {
		return orgpki.Status{}, err
	}
	return checkStatus(data, pins)
}

// checkStatus is the relay's status copy data, checked under pins.
func checkStatus(data []byte, pins orgpki.Pins) (orgpki.Status, error) {
	if data == nil {
		return orgpki.Status{}, errors.New("the relay holds no status of this organisation (is nfltr up running?)")
	}
	var signed orgpki.SignedStatus
	if err := json.Unmarshal(data, &signed); err != nil {
		return orgpki.Status{}, fmt.Errorf("the relay's status: %w", err)
	}
	st, _, err := orgpki.VerifyStatus(signed, pins.Root)
	if err == nil && st.OrgID != pins.OrgID {
		err = fmt.Errorf("the relay's status is of organisation %s, not %s", st.OrgID, pins.OrgID)
	}
	return st, err
}

// approveRenew answers a renew wish: the issuer's renewal request from
// its verified status, checked and signed by the root under one approval
// (answerRenewal: the certificate, the checkpoint and the CRL of issuers
// it holds; OrgDash.tla I6 OneTouchRenew), sent to the issuer as an order
// on the enrol drop box (orgenrol.SendRenewal: the issuer installs it,
// InstallRenewal refusing an old answer), then the wish dropped.
func approveRenew(ctx context.Context, e env, wr wishRelay, mb orgenrol.Mailbox, pins orgpki.Pins, w mailboxclient.OrgWish, wait time.Duration) error {
	st, err := verifiedStatus(ctx, wr, pins)
	if err == nil && st.Renewal == nil {
		err = errors.New("the organisation's status carries no renewal request")
	}
	if err == nil && len(w.Groups) > 0 && !sameSet(w.Groups, st.Renewal.Groups) {
		err = fmt.Errorf("it asks for groups %s, the issuer's request for %s: widen with nfltr org issuer renew --groups on the issuer's machine", strings.Join(w.Groups, ","), strings.Join(st.Renewal.Groups, ","))
	}
	if err != nil {
		return fmt.Errorf("wish %s: %w; nothing was signed (nfltr access deny %s)", w.ID, err, w.ID)
	}
	_, ans, err := answerRenewal(e, *st.Renewal, false)
	if errors.Is(err, orgpki.ErrRefused) {
		err = fmt.Errorf("wish %s: %w (FILE: nfltr org issuer renew --request-out FILE on the issuer's machine; or nfltr access deny %s)", w.ID, err, w.ID)
	}
	if err != nil {
		return err
	}
	until, err := orgenrol.SendRenewal(ctx, transportcli.DeclareOrg(mb, mailboxclient.ShareMember), pins.OrgID, ans, wait)
	if err != nil {
		return fmt.Errorf("the root signed the renewal, the issuer did not install it: %w (the wish stays pending)", err)
	}
	if err := wr.DropOrgWish(ctx, pins.OrgID, w.ID); err != nil {
		fmt.Fprintf(e.stderr, "the wish %s was not dropped (%v): the dashboard shows it until the relay drops it\n", w.ID, err)
	}
	fmt.Fprintf(e.stdout, "renewed the issuer of organisation %s until %s by the root's answer\n", pins.OrgID, until.UTC().Format(time.RFC3339))
	return nil
}

// moveGroupsError: groups, a move's, are none, outside the issuer's bound
// in st, or m's already.
func moveGroupsError(st orgpki.Status, m orgpki.StatusMember, groups []string) error {
	iss, err := x509.ParseCertificate(st.Issuer)
	if err != nil {
		return fmt.Errorf("the status's issuer certificate: %w", err)
	}
	bound := iss.Subject.OrganizationalUnit
	switch {
	case len(groups) == 0:
		return errors.New("it names no groups")
	case slices.ContainsFunc(groups, func(g string) bool { return !slices.Contains(bound, g) }):
		return fmt.Errorf("it asks for groups %s, the issuer may issue %s: widen with nfltr org issuer renew --groups on the issuer's machine", strings.Join(groups, ","), strings.Join(bound, ","))
	case sameSet(groups, m.Groups):
		return fmt.Errorf("%s is in groups %s already", m.Name, strings.Join(groups, ","))
	}
	return nil
}

// listWishes says what each wish changes, as its approval would, or why it
// would be refused: nothing the relay wrote but the ids, which are asked for.
func listWishes(e env, org string, wishes []mailboxclient.OrgWish) error {
	if len(wishes) == 0 {
		fmt.Fprintf(e.stdout, "organisation %s: no pending wishes of the dashboard; people's requests for access: nfltr access grants\n", org)
		return nil
	}
	fmt.Fprintf(e.stdout, "organisation %s: pending wishes (nfltr access approve <id>, or nfltr access deny <id>)\n", org)
	for _, w := range wishes {
		fmt.Fprintf(e.stdout, "  %s  asked %s\n", termtext.Safe(w.ID), ageOf(w, e.now()))
		var lines []string
		err := live(w, e.now())
		if w.Act == mailboxclient.ActRenew {
			lines, err = []string{"renew the issuer"}, nil
		} else if err == nil {
			var s sheet
			_, s, err = readRequest(e, w)
			lines = s.lines()
		}
		if err != nil {
			lines = []string{"refused: " + err.Error()}
		}
		for _, l := range lines {
			fmt.Fprintln(e.stdout, "    "+termtext.Long(l))
		}
	}
	return nil
}
