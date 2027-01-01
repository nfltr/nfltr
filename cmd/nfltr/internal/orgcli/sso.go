// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr org sso: the issuer's sign-in rules (relay org/orgpki signin.go):
// which IdP and client ids an invited person signs in with, and the groups
// their machine joins. A rule enrols no one by itself: a new person also
// needs an invite (nfltr people invite).

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"

	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

func cmdSSO(args []string, e env) error {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "add":
		return cmdSSOAdd(args, e)
	case "list":
		v, err := readRoot(e)
		if err != nil {
			return err
		}
		rules := v.rules
		if len(rules) == 0 {
			fmt.Fprintln(e.stdout, "no sign-in rule: nfltr org sso add --id ID --issuer URL --client-id ID --groups G")
		}
		for _, r := range rules {
			fmt.Fprintf(e.stdout, "%s  issuer %s  clients %s  app %s  groups %s\n", r.ID, r.Issuer, strings.Join(r.ClientIDs, ","), r.App, strings.Join(r.Groups, ","))
		}
		return nil
	case "pin":
		if len(args) != 1 {
			return usageError{errors.New("usage: nfltr org sso pin ID (the ids: nfltr org sso list)")}
		}
		return cmdSSOPin(args[0], e)
	case "remove":
		if len(args) != 1 {
			return usageError{errors.New("usage: nfltr org sso remove ID")}
		}
		if err := withIssuer(e, func(iss *orgpki.Issuer) error { return iss.RemoveSignInRule(args[0], e.now()) }); err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "removed sign-in rule %s: it enrols no machine from now\n", args[0])
		return nil
	}
	return usageError{errors.New("usage: nfltr org sso add|list|pin|remove")}
}

// cmdSSOPin re-pins rule id to the keys its IdP publishes now (relay
// spec/orgidp README, key rotation): the IdP publishes its next key ahead,
// so a pin holds it; a rule pinned before the IdP rotated past it is
// refused at sign-in naming this command. Only a pinned rule; the same
// keys sign nothing again.
func cmdSSOPin(id string, e env) error {
	v, err := readRoot(e)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(v.rules, func(r orgpki.SignInRule) bool { return r.ID == id })
	if i < 0 {
		return fmt.Errorf("no sign-in rule %s here: nfltr org sso list names them; nothing was signed", id)
	}
	r := v.rules[i]
	if len(r.Keys) == 0 {
		return fmt.Errorf("sign-in rule %s pins no key (it takes the keys %s publishes at each sign-in), so there is nothing to re-pin; nothing was signed", id, r.Issuer)
	}
	hc := idpClient()
	jwks, err := idpDiscovery(hc, r.Issuer)
	if err == nil {
		r.Keys, err = idpKeys(hc, r.Issuer, jwks)
	}
	if err != nil {
		return fmt.Errorf("re-pin %s: %w; nothing was signed: run nfltr org sso pin %s again once %s answers", id, err, id, r.Issuer)
	}
	if slices.EqualFunc(r.Keys, v.rules[i].Keys, bytes.Equal) {
		fmt.Fprintf(e.stdout, "sign-in rule %s already pins the %d keys %s publishes; nothing was signed\n", id, len(r.Keys), r.Issuer)
		return nil
	}
	if err := withIssuer(e, func(iss *orgpki.Issuer) error { return iss.AddSignInRule(r, e.now()) }); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Security decision: sign-in rule %s now pins the %d keys %s publishes (it pinned %d), fetched over https from its discovery document; tokens under any other key are refused.\nNext: whoever was refused signs in again (nfltr login --join INVITE)\n", id, len(r.Keys), r.Issuer, len(v.rules[i].Keys))
	return nil
}

func cmdSSOAdd(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org sso add", flag.ContinueOnError)
	id := fs.String("id", "", "the rule's `id`, as nfltr people invite --sign-in names it (required)")
	issuer := fs.String("issuer", "", "the IdP's issuer `URL` (https; its discovery document is under it) (required)")
	clients := fs.String("client-id", "", "the nfltr app's public client `ids` at the IdP, comma separated (required)")
	app := fs.String("app", "nfltr", "the `app` a joined machine is named after (<app>-<n>)")
	groups := fs.String("groups", "", "the issuer's `groups` a joined machine is in, comma separated (required)")
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	if *id == "" || *issuer == "" || *clients == "" || *groups == "" || fs.NArg() != 0 {
		return usageError{errors.New("--id, --issuer, --client-id and --groups are required")}
	}
	r := orgpki.SignInRule{ID: *id, Issuer: *issuer, ClientIDs: splitList(*clients), App: *app, Groups: splitList(*groups)}
	if err := withIssuer(e, func(iss *orgpki.Issuer) error { return iss.AddSignInRule(r, e.now()) }); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "sign-in rule %s: people you invite sign in at %s and their machines join groups %s\n", r.ID, r.Issuer, strings.Join(r.Groups, ","))
	return nil
}

// withIssuer runs f on the issuer here, under its store's lock.
func withIssuer(e env, f func(*orgpki.Issuer) error) error {
	if !orgissuer.Exists(e.dir) {
		return errNoIssuer(e.dir)
	}
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return err
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		return err
	}
	return f(iss)
}
