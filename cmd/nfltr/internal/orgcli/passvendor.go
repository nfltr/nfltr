// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// Access passed to another organisation's person: the engineer prints their machine's key (nfltr access key), who
// has the access signs a step for it (orgid GiveOutside) and has the own
// issuer list it, and the engineer keeps the line as a colleague does, with
// the customer's root pinned by its id first. Every name that organisation
// gives is its own word: whoever signs compares a code by phone.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
)

func cmdAccessKey(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr access key", flag.ContinueOnError)
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	id, err := orgid.Load(memberDir(e))
	if err != nil {
		return err
	}
	k, err := id.OutsideKey()
	if err != nil {
		return err
	}
	org, name := k.Org()
	fmt.Fprintf(e.stdout, "Send this line to the person of another organisation who lets you in. Nothing in it is secret:\n  %s\nIt says that this machine's key is of %s, organisation %s (%s). For them that is only your word, so they ask you by phone for this code:\n  %s\n",
		k.Line(), k.Name(), claim(name), org, k.Code())
	return nil
}

// passOutside passes ask to the key that line names, once the person here has
// compared its code, or gave it (--code).
func passOutside(e env, v memberView, ask orgid.PassAsk, line, code string, now time.Time, wait time.Duration) error {
	k, err := orgid.ReadKeyLine(line)
	if err != nil {
		return err
	}
	vid, name := k.Org()
	// What cannot be given is refused before anybody is asked to phone.
	if err := v.id.TryOutside(ask, k, now); err != nil {
		return err
	}
	who := outsider(e.dir, k.Who, k.VOrg, vid)
	if err := sameCode(e, k, who, name, code); err != nil {
		return err
	}
	now = e.now()
	ctx, cancel := context.WithTimeout(context.Background(), wait+30*time.Second)
	defer cancel()
	out, p, act, err := v.id.GiveOutside(ask, k, now)
	if err != nil {
		return err
	}
	if err := knowVendor(e.dir, k.VOrg, vid); err != nil { // the list names its log then
		fmt.Fprintf(e.stderr, "nfltr access pass: %v\n", err)
	}
	_, err = orgenrol.SendGrant(ctx, transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember), v.pins.OrgID, act, wait)
	if errors.Is(err, orgenrol.ErrIssuerRefused) {
		if err := v.id.ForgetGiven(p.ID, now); err != nil {
			fmt.Fprintf(e.stderr, "nfltr access pass: %v\n", err)
		}
	}
	switch {
	case errors.Is(err, orgenrol.ErrIssuerRefused) && strings.Contains(err.Error(), "no grant act"):
		return errors.New("your organisation's issuer runs an nfltr from before v2.1.148, which lists no pass for another organisation, so the relay would not let them through; nothing was passed on. Update it there: nfltr update")
	case errors.Is(err, orgenrol.ErrIssuerRefused):
		return fmt.Errorf("%w; nothing was passed on", err)
	case err != nil: // the issuer may read it yet, so this machine keeps the pass and can end it
		return fmt.Errorf("%w; the issuer has to list a pass for another organisation, or the relay does not let them through. It may still list this one, %s: end it with nfltr access revoke %s, and pass %s on again once the issuer runs (nfltr up on its machine)", err, p.ID, p.ID, p.Target())
	}
	on := "They cannot pass it on."
	if p.More > 0 {
		on = "They may pass it on " + times(p.More) + ", to a colleague of their organisation."
	}
	fmt.Fprintf(e.stdout, "%s may use %s until %s. %s The audit records every session.\nSend them this line; it works on that machine only, and shows its reader who may use what:\n  nfltr access take %s\nEnd it: nfltr access revoke %s\n",
		who, p.Target(), passEnd(p.Until, now), on, out, p.ID)
	return nil
}

// sameCode has the person here compare k's code with the one its machine
// shows; code is one they were read already.
func sameCode(e env, k orgid.OutsideKey, who, org, code string) error {
	plain := func(s string) string { return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(s)) }
	if code != "" {
		if plain(code) != plain(k.Code()) {
			return fmt.Errorf("the code of this key is %s, not %s: somebody may have changed the line on its way. Nothing was passed on. Ask for the line again, and for the code by phone", k.Code(), claim(code))
		}
		return nil
	}
	fmt.Fprintf(e.stderr, "This key says it is of %s, which calls itself %s. Both names are their own word.\nCall them on a number you know. On their machine nfltr access key shows this code:\n  %s\n", who, claim(org), k.Code())
	const without = "no terminal is attached to say that you compared the code: give the one they read to you with --code; nothing was passed on"
	if e.confirm == nil {
		return errors.New(without)
	}
	ok, err := e.confirm("Did they read you the same code? [y/N] ")
	if err != nil {
		return fmt.Errorf("%w: %s", err, without)
	}
	if !ok {
		return errors.New("nothing was passed on: ask them for the line again (nfltr access key)")
	}
	return nil
}

// outsider is a person of another organisation (log id vorg, id vid) as a
// line names them: their name, a claim, with the organisation's id, which is
// checked, and this machine's name for it when it has one.
func outsider(dir, who, vorg, vid string) string {
	_, name, _ := strings.Cut(who, ":")
	names, _ := vendorNames(dir) // an unreadable file names nobody
	n := names[vorg]
	if vid == "" {
		vid = n.ID
	}
	if vid == "" {
		vid = "with the member log " + vorg[:min(len(vorg), 12)]
	}
	if n.Name != "" && n.ID == vid {
		return fmt.Sprintf("%s of organisation %s (your name for it: %s)", claim(name), vid, n.Name)
	}
	return fmt.Sprintf("%s of organisation %s", claim(name), vid)
}

// takeOutside is access take of a pass that organisation org's member gave
// this machine: org's root, pinned by its id, comes first, so its list says
// whether the pass was ended.
func takeOutside(ctx context.Context, e env, v memberView, org, line string) error {
	if err := v.id.TryTake(line, e.now()); err != nil { // nothing is kept of an organisation for a line that is not this machine's
		return err
	}
	mb := transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember)
	ver, err := orgenrol.TrustOrg(ctx, mb, v.id.Partners(), org, orgenrol.AnswerWait, e.now)
	if err != nil {
		return fmt.Errorf("organisation %s: %w", claim(org), err)
	}
	if err := v.id.TakeCrossOrg(org, ver, nil, nil); err != nil { // by which TakePass checks who gave it
		return err
	}
	now := e.now()
	if _, _, err := v.id.TakePass(line, now); err != nil {
		return err
	}
	if err := transportcli.AddCustomer(v.dir, org); err != nil { // sessions read its list from then on
		return fmt.Errorf("%w; then take the pass again", err)
	}
	if _, err := transportcli.TakeCustomer(ctx, v.id, mb, org, v.dir); err != nil {
		return fmt.Errorf("%w; then take the pass again", err)
	}
	p, _, err := v.id.TakePass(line, now)
	if err != nil { // ended since, by that organisation's list
		return err
	}
	by, of, word := p.Giver(), "", " The name is their own word."
	if !p.ByOutside { // a colleague passed it on
		by, of, word = by+" of your organisation", " of organisation "+org, ""
	}
	fmt.Fprintf(e.stdout, "%s lets you use %s%s until %s.%s\nTry it: %s\n", by, p.Target(), of, passEnd(p.Until, now), word, tryIt(p))
	if p.More > 0 {
		fmt.Fprintf(e.stdout, "You may pass it on %s, to a colleague of your organisation: nfltr access pass --org %s %s MACHINE\n", times(p.More), org, p.Target())
	}
	return nil
}

// passedHere names the other organisation whose service target this machine
// has a pass for, and the command that passes it on: "" when it has none.
func passedHere(v memberView, target string, now time.Time) string {
	taken, _ := v.id.TakenPasses(now)
	for _, p := range taken {
		if p.Org != "" && p.Target() == target && !p.Over(now) {
			return fmt.Sprintf("; %s passed you access to its %s, and a name without --org is only ever your own organisation's: nfltr access pass --org %s %s MACHINE", p.Giver(), target, p.Org, target)
		}
	}
	return ""
}

// revokeOutside ends p, which this machine passed to a colleague on access of
// organisation p.Org: that organisation's issuer lists it, and nobody here
// can do more.
func revokeOutside(ctx context.Context, e env, v memberView, p orgid.Pass, act orgid.SignedAct, wait time.Duration) error {
	_, err := orgenrol.SendCrossGrant(ctx, transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember), p.Org, v.pins.OrgID, act, wait)
	switch {
	case err == nil, errors.Is(err, orgenrol.ErrIssuerRefused) && strings.Contains(err.Error(), "revoked already"):
		if err := v.id.ForgetGiven(p.ID, e.now()); err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "%s is ended: organisation %s's issuer lists it, and %s ends %s's sessions on it when it reads that list, within 30 seconds while it is online.\n", p.ID, p.Org, p.Machine, p.For)
		return nil
	case errors.Is(err, orgenrol.ErrNoAnswer):
		return fmt.Errorf("%s is not ended yet: organisation %s's issuer did not answer within %s. It reads this once it runs; run nfltr access revoke %s again to be sure, or ask whoever passed you the access to end theirs, which ends this one too", p.ID, p.Org, wait, p.ID)
	}
	return fmt.Errorf("%s is not ended: %w. Ask whoever passed you the access to end theirs, which ends this one too; by itself it ends at %s", p.ID, err, passEnd(p.Until, e.now()))
}

// passCommand is the command that uses p's service with nfltr's own name for
// it.
func passCommand(p orgid.Pass) string {
	return transportcli.GrantedCommand(svcname.Name{Where: p.Machine, Service: p.Service}, p.Org)
}
