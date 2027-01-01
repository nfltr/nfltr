// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr access invite: the customer's root signs one code a vendor's
// engineer passes to nfltr access request in place of the organisation id,
// the machine and the service. It grants nothing: the request it fills in
// is approved as any vendor's (crossorg.go). The code is a signed token in
// the manner of a JWS compact serialisation (RFC 7515): its body, then the
// root's signature over a domain prefix and the body's exact bytes. The body
// carries the root's public key, which the organisation id is the hash of
// (orgpki.OrgID), so the vendor checks it with nothing but the code: a
// forged, altered or expired invite is refused before the relay is opened.

import (
	"cmp"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

const (
	invitePrefix       = "nfltr-invite:"
	vendorInviteDomain = "nfltr access invite v1\n" // what the root signs, before the body: no other root signature reads as an invite
	maxInvite          = 30 * 24 * time.Hour
)

// invite is a code's body.
type invite struct {
	Org      string `json:"org"`
	Where    string `json:"where"` // machine:NAME
	Service  string `json:"service"`
	Approver string `json:"approver"`
	Until    int64  `json:"until"` // Unix seconds
	Key      []byte `json:"key"`   // the root's public key, PKIX DER
}

// signInvite is the code of inv, signed by root (its Key root's).
func signInvite(root crypto.Signer, inv invite) (string, error) {
	var err error
	if inv.Key, err = x509.MarshalPKIXPublicKey(root.Public()); err != nil {
		return "", err
	}
	body, err := json.Marshal(inv)
	if err != nil {
		return "", err
	}
	sig, err := crypto.SignMessage(root, rand.Reader, append([]byte(vendorInviteDomain), body...), crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("root signature: %w", err)
	}
	return invitePrefix + base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// parseInvite is code's invite when the root of the organisation it names
// signed it and it has not ended at now.
func parseInvite(code string, now time.Time) (invite, error) {
	b64, s64, ok := strings.Cut(strings.TrimPrefix(strings.TrimSpace(code), invitePrefix), ".")
	body, err1 := base64.RawURLEncoding.DecodeString(b64)
	sig, err2 := base64.RawURLEncoding.DecodeString(s64)
	var inv invite
	if !ok || err1 != nil || err2 != nil || json.Unmarshal(body, &inv) != nil {
		return invite{}, errors.New("the invite is not a whole code: copy all of it")
	}
	pub, err := x509.ParsePKIXPublicKey(inv.Key)
	if err != nil {
		return invite{}, fmt.Errorf("the invite's key: %w", err)
	}
	if id, err := orgpki.OrgID(pub); err != nil || id != inv.Org {
		return invite{}, fmt.Errorf("the invite's key is not organisation %s's root: refused", inv.Org)
	}
	if !orgid.RootSigned(&x509.Certificate{PublicKey: pub}, append([]byte(vendorInviteDomain), body...), sig) {
		return invite{}, fmt.Errorf("the invite is not signed by organisation %s's root (altered?): refused", inv.Org)
	}
	if end := time.Unix(inv.Until, 0); !now.Before(end) {
		return invite{}, fmt.Errorf("the invite ended at %s: ask the customer for a new one", end.UTC().Format(time.RFC3339))
	}
	m, ok := strings.CutPrefix(inv.Where, orgid.KindMachine+":")
	if !ok || orgpki.ValidLabel("machine", m) != nil || inv.Service == "" {
		return invite{}, fmt.Errorf("the invite names no machine and service (%s/%s)", inv.Where, inv.Service)
	}
	return inv, nil
}

// warnUnserved says, before the root is asked to sign, that machine is
// online and serves no service of that name (a typo, or one not started
// yet), naming those it serves. A machine offline, or a relay that does not
// answer, says nothing: the invite may be for later.
func warnUnserved(ctx context.Context, e env, machine, service string) {
	if e.services == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	serves, err := e.services(ctx, machine)
	if err != nil || len(serves) == 0 || slices.Contains(serves, service) {
		return
	}
	fmt.Fprintf(e.stderr, "Warning: %s is online and serves no %s (it serves %s): the invite is for %s/%s all the same. If the name is a typo, interrupt this and run nfltr access invite %s/<service> again.\n",
		machine, service, strings.Join(serves, ", "), machine, service, machine)
}

func cmdAccessInvite(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr access invite", flag.ContinueOnError)
	wait := fs.Duration("wait", orgenrol.AnswerWait, "how long to wait for the issuer (nfltr up) to take the rules")
	dur := fs.Duration("for", 24*time.Hour, "how long the invite can be used, as 24h or 1w (at most 720h)")
	approver := fs.String("approver", "", "the `person` who approves the vendor's requests (default: the owner)")
	pos, err := parseArgs(fs, args, e)
	if err != nil {
		return err
	}
	where, service, ok := strings.Cut(strings.Join(pos[:min(len(pos), 1)], ""), "/")
	if len(pos) != 1 || !ok || service == "" {
		return usageError{errors.New("usage: nfltr access invite MACHINE/SERVICE [--for 24h] [--approver PERSON]")}
	}
	if *dur <= 0 || *dur > maxInvite {
		return usageError{fmt.Errorf("--for %s: an invite lasts more than 0 and at most %s", *dur, maxInvite)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), *wait+30*time.Second)
	defer cancel()
	v, err := readAccess(ctx, e)
	if err != nil {
		return err
	}
	place, err := v.principal(where, false)
	if err != nil {
		return usageError{err}
	}
	if !strings.HasPrefix(place, orgid.KindMachine+":") {
		return usageError{fmt.Errorf("%s: a vendor asks for a service of one machine, not of a group", place)}
	}
	if id, err := orgpki.OrgID(v.pins.Root.PublicKey); err != nil || id != v.pins.OrgID {
		return errors.New("this organisation's root was rotated, and a vendor's machine does not take an invite of a rotated root yet, so no vendor could use the invite; the vendor's engineer asks by this organisation's id instead (on their machine: nfltr access request " + plainService(place, service) + " --org " + v.pins.OrgID + " --reason WHY), or joins as a person: nfltr people invite EMAIL --allow " + plainService(place, service) + "; nothing was signed")
	}
	person := cmp.Or(*approver, ownerPerson(v.pins.OrgID))
	i := slices.IndexFunc(v.policy.Approvers, func(a orgid.Approver) bool { return a.Where == place && a.Service == service })
	if i >= 0 && !slices.Contains(v.policy.Approvers[i].People, person) {
		return fmt.Errorf("%s does not approve %s (its approvers: %s): nfltr access approvers %s/%s ... names them; nothing was signed",
			person, plainService(place, service), strings.Join(v.policy.Approvers[i].People, ", "), place, service)
	}
	var p orgid.Policy
	if i < 0 {
		if p, err = withApprovers(v, place, service, []string{person}); err != nil {
			return err
		}
	}
	warnUnserved(ctx, e, strings.TrimPrefix(place, orgid.KindMachine+":"), service)
	keys, err := rootKeysOf(v.pins.RootKind, e)
	if err != nil {
		return err
	}
	n, q := 1, fmt.Sprintf("Invite a vendor to ask for %s, approved by %s?", plainService(place, service), person)
	if i < 0 {
		n, q = 3, fmt.Sprintf("Let %s approve requests for %s, and invite a vendor to ask for it?", person, plainService(place, service)) // the rules, their member-log entry, the invite
	}
	root, err := keys.OpenBatch(v.pins.RootLabel, v.pins.Root.PublicKey, q, n)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if i < 0 {
		if err := nameApprovers(ctx, e, v, root, p, place, service, []string{person}, *wait); err != nil {
			return err
		}
	}
	until := e.now().Add(*dur)
	code, err := signInvite(root, invite{Org: v.pins.OrgID, Where: place, Service: service, Approver: person, Until: until.Unix()})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Send this to the vendor; their engineer runs, before %s:\n\n  nfltr access request %s\n\nIt grants nothing: %s approves each request (nfltr access approve).\n",
		until.UTC().Format(time.RFC3339), code, person)
	return nil
}
