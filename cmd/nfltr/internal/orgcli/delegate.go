// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr org delegate (the hosted issuer's slice 4): on the machine holding both the issuer and the root, the root signs a version
// of the organisation's members, revoked names and rules naming the
// relay's hosted signer, and gives it to the relay, which then renews
// members' certificates while this machine is off, only as far as the
// version says, up to its end 7 days on. The first run makes the re-date
// key (orgissuer.RedateKeyFile), which marks the organisation hosted:
// from then on every leaf the issuer signs carries its entry salt, so a
// member renews through the relay from its first renewal after it. A rule
// change (nfltr access allow, remove), a revoke (nfltr machines revoke) or
// a removal (nfltr people remove) made on this machine runs it itself
// (redelegate); a join or a removal through the member log, which the
// issuer answers with no root, needs it run by hand. While nfltr up runs
// here it re-dates the version before its end (transportcli.KeepRedated),
// never past the horizon, and never a version that lists a member revoked
// since. --suspend NAME asks the relay's hosted signer to renew a member
// no more (its certificate ends within a day; the relay server's
// spec/HostedIssuer Suspend); only the root lifts it: --resume NAME signs
// the next version listing the member's entry to resume (Resume).

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

func cmdDelegate(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org delegate", flag.ContinueOnError)
	redate := fs.Bool("redate", false, "extend the last version's end with the re-date key, its content unchanged, up to the horizon the root signed (no root)")
	suspend := fs.String("suspend", "", "ask the relay's hosted signer to renew this member no more (its certificate ends within a day); only --resume lifts it")
	resume := fs.String("resume", "", "sign the next version, lifting the relay's suspend of this member (the root)")
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	n := 0
	for _, set := range []bool{*redate, *suspend != "", *resume != ""} {
		if set {
			n++
		}
	}
	if fs.NArg() != 0 || n > 1 {
		return usageError{errors.New("usage: nfltr org delegate [--redate | --suspend NAME | --resume NAME]")}
	}
	switch {
	case *redate:
		return redateVersion(e)
	case *suspend != "":
		return suspendMember(e, *suspend)
	case *resume != "":
		if err := delegateVersion(e, nil, *resume); err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "resumed: %s; the relay's hosted signer renews it again\n", *resume)
		return nil
	}
	return delegateVersion(e, nil, "")
}

// hostedSuspender is the relay's hosted signer's suspend
// (mailboxclient.Client.SuspendOrgHosted).
type hostedSuspender interface {
	SuspendOrgHosted(ctx context.Context, orgID, name string) error
}

// suspendMember is nfltr org delegate --suspend name: on the issuer's
// machine of a hosted organisation, name a member (refused before the
// relay is asked otherwise), the relay's hosted signer renews it no more.
func suspendMember(e env, name string) error {
	if !hosted(e) {
		return errors.New("this organisation is not hosted: run nfltr org delegate first")
	}
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return err
	}
	lines, err := s.Lines()
	var iss *orgpki.Issuer
	if err == nil {
		iss, err = s.Open()
	}
	if err == nil {
		_, err = iss.HostedEntry(name)
	}
	s.Unlock()
	if err != nil {
		return fmt.Errorf("%w (nfltr people list names the members)", err)
	}
	pins, err := orgpki.ReadPins(lines)
	if err != nil {
		return err
	}
	mb, err := e.mailbox()
	if err != nil {
		return err
	}
	hs, ok := mb.(hostedSuspender)
	if !ok {
		return errors.New("this relay client has no hosted signer")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := hs.SuspendOrgHosted(ctx, pins.OrgID, name); err != nil {
		return fmt.Errorf("the relay's hosted signer: %w", err)
	}
	fmt.Fprintf(e.stdout, "suspended: the relay's hosted signer renews %s no more; its certificate ends within 24 h. To lift it: nfltr org delegate --resume %s (the root); to end it for good: nfltr machines revoke %s\n", name, name, name)
	return nil
}

// redateVersion is nfltr org delegate --redate (HostedIssuer.tla Redate;
// transportcli.RedateHosted, which nfltr up also runs).
func redateVersion(e env) error {
	mb, err := e.mailbox()
	if err != nil {
		return err
	}
	did, err := transportcli.RedateHosted(e.dir, mb, e.now(), 0)
	if err != nil {
		return err
	}
	fmt.Fprintln(e.stdout, did)
	return nil
}

// redelegate is the auto-sign on change (hosted signer): on the
// root's machine of a hosted organisation (its re-date key here), a rule
// or revoke change made here signs and uploads the next version, with the
// root the change opened (nil: opened here, its prompt), so the relay's
// hosted signer follows the change with no hand step. Not hosted:
// nothing. A failure leaves the change made and names nfltr org delegate.
func redelegate(e env, root crypto.Signer) {
	if !hosted(e) {
		return
	}
	if err := delegateVersion(e, root, ""); err != nil {
		fmt.Fprintf(e.stderr, "the relay's hosted signer does not hold this change yet, and the members it renews go by the version before it until it does: %v; run nfltr org delegate\n", err)
	}
}

// hosted reports whether this machine holds the issuer of a hosted
// organisation (nfltr org delegate's re-date key).
func hosted(e env) bool {
	_, err := os.Stat(filepath.Join(e.dir, orgissuer.RedateKeyFile))
	return err == nil
}

// delegateVersion signs the next version with root (nil: opened here)
// and gives it to the relay's hosted signer; resume (not ""): the version
// lifts the relay's suspend of that member.
func delegateVersion(e env, root crypto.Signer, resume string) error {
	mb, err := e.mailbox()
	if err != nil {
		return err
	}
	hr, ok := mb.(transportcli.HostedRelay)
	if !ok {
		return errors.New("this relay client has no hosted signer")
	}
	if resume != "" && !hosted(e) {
		return errors.New("this organisation is not hosted: run nfltr org delegate first")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return err
	}
	locked := true
	defer func() {
		if locked {
			s.Unlock()
		}
	}()
	lines, err := s.Lines()
	if err != nil {
		return err
	}
	pins, err := orgpki.ReadPins(lines)
	if err != nil {
		return err
	}
	delegate, err := hr.OrgHostedDelegate(ctx, pins.OrgID)
	if err != nil {
		return fmt.Errorf("the relay's hosted signer: %w", err)
	}
	rd, err := transportcli.RedateKey(s.Path(orgissuer.RedateKeyFile))
	if err != nil {
		return err
	}
	iss, err := s.Open() // after the re-date key: hosted from here on
	if err != nil {
		return err
	}
	now := e.now()
	number := now.UnixMilli()
	if last, err := lastVersion(s.Path(orgissuer.VersionFile)); err != nil {
		return err
	} else if last = max(last, ownNewest(e.dir).Version); last >= number {
		number = last + 1
	}
	d, err := iss.HostedDelegation(number, delegate, rd.Public(), now)
	if err != nil {
		return err
	}
	if resume != "" {
		entry, err := iss.HostedEntry(resume)
		if err != nil {
			return fmt.Errorf("%w (nfltr people list names the members)", err)
		}
		d.Resume = [][]byte{entry}
	}
	s.Unlock() // the root's prompt waits for the owner; the issuer answers meanwhile
	locked = false
	if root == nil {
		keys, err := rootKeysOf(pins.RootKind, e)
		if err != nil {
			return err
		}
		root, err = keys.Open(pins.RootLabel, pins.Root.PublicKey, fmt.Sprintf("let the relay renew %d members' certificates until %s", len(d.Entries), d.End.UTC().Format(time.RFC3339)))
		if errors.Is(err, os.ErrNotExist) {
			err = fmt.Errorf("%w: the root is not on this machine; run nfltr org delegate on the machine with the issuer and the root", err)
		}
		if err != nil {
			return err
		}
	}
	sd, err := orgpki.SignDelegation(root, d)
	if err != nil {
		return err
	}
	b, err := json.Marshal(sd)
	if err != nil {
		return err
	}
	if err := transportcli.GiveVersion(ctx, hr, s.Path(orgissuer.VersionFile), pins.OrgID, b); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "delegated: version %d, %d members, %d revoked, until %s\n", d.Number, len(d.Entries), len(d.CRL), d.End.UTC().Format(time.RFC3339))
	return nil
}

// lastVersion is the number of the version at path (the last one the
// root here signed), 0 for none. It is the root's own file: its
// signature is not checked again.
func lastVersion(path string) (int64, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the issuer's own directory
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var sd orghosted.SignedDelegation
	var d orghosted.Delegation
	if err := json.Unmarshal(b, &sd); err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	if err := json.Unmarshal(sd.Body, &d); err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	return d.Number, nil
}
