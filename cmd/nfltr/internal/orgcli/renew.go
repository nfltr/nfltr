// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr org issuer renew|sign: the issuer certificate for 30 more days and
// a root checkpoint of the log. With the root on the issuer's machine,
// `issuer renew` does both there. With the issuer on another machine (the
// root stays with its owner), the issuer's machine writes a request
// (`renew --request-out`), the root's machine answers it (`sign`) and the
// issuer's machine installs the answer (`renew --answer`): plain files or
// stdin/stdout, carried by the owner (ssh, a file). orgpki renew.go.

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

const (
	issuerUsage  = "usage: nfltr org issuer renew [--groups G,G] [--request-out FILE|- | --answer FILE|-] | nfltr org issuer sign --request FILE|- [--answer-out FILE|-] [--groups G,G] | nfltr org issuer revoke <issuer key fingerprint>"
	maxRenewFile = 1 << 20
)

func cmdIssuer(args []string, e env) error {
	sub := map[string]func([]string, env) error{"renew": issuerRenew, "sign": issuerSign, "revoke": issuerRevoke}
	if len(args) == 0 || sub[args[0]] == nil {
		return usageError{errors.New(issuerUsage)}
	}
	return sub[args[0]](args[1:], e)
}

func issuerRenew(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org issuer renew", flag.ContinueOnError)
	groups := fs.String("groups", "", "the `groups` the issuer may issue (default: its current ones)")
	reqOut := fs.String("request-out", "", "the root is on another machine: write a renewal request to `FILE` (- for stdout) for nfltr org issuer sign there; commits nothing")
	answer := fs.String("answer", "", "install the root's answer from `FILE` (- for stdin), from nfltr org issuer sign")
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	if fs.NArg() != 0 || (*reqOut != "" && *answer != "") || (*answer != "" && *groups != "") {
		return usageError{errors.New(issuerUsage)}
	}
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return err
	}
	defer func() { s.Unlock() }()
	iss, err := s.Open()
	if err != nil {
		return err
	}
	before := iss.Groups()
	gs := splitList(*groups)
	if len(gs) == 0 {
		gs = before
	}
	if *reqOut == "" && *answer == "" {
		// The root on this machine signs the remote renewal's request
		// outside the directory's lock: its prompts (Touch ID, the
		// passphrase) wait for the owner, and the issuer service answers
		// enrolments and renewals under that lock meanwhile. The answer
		// checkpoints the head as of the request, a head of the log however
		// it moved on (orgpki InstallRenewal, BIND:renew.head).
		if s, iss, err = renewHere(s, iss, gs, *groups != "", e); err != nil {
			return err
		}
	}
	switch {
	case *reqOut != "":
		req, err := iss.RenewalRequest(gs)
		if err != nil {
			return err
		}
		data, _ := json.Marshal(req)
		if err := writeOut(*reqOut, append(data, '\n'), e); err != nil {
			return err
		}
		fmt.Fprintf(e.stderr, "renewal request: organisation %s, groups %s, log head %s.\nOn the root's machine: nfltr org issuer sign --request FILE; then here: nfltr org issuer renew --answer FILE\n",
			req.OrgID, strings.Join(req.Groups, ","), req.Head)
		return nil
	case *answer != "":
		data, err := readIn(*answer, e)
		if err != nil {
			return err
		}
		var a orgpki.IssuerRenewal
		if err := decodeStrict(data, &a); err != nil {
			return fmt.Errorf("not an answer of nfltr org issuer sign: %w", err)
		}
		if err := install(s, iss, a, e.now()); err != nil {
			return err
		}
	}
	fmt.Fprintf(e.stdout, "issuer renewed: groups %s, until %s; log checkpoint %s\n",
		strings.Join(iss.Groups(), ","), iss.Cert().NotAfter.UTC().Format(time.RFC3339), iss.Head())
	if added := slices.DeleteFunc(iss.Groups(), func(g string) bool { return slices.Contains(before, g) }); len(added) > 0 {
		fmt.Fprint(e.stderr, newGroupsNext(added))
	}
	return nil
}

// newGroupsNext is what nfltr org issuer renew says once the issuer issues
// the groups added: where a machine can be added to them, and when. This
// machine reads the issuer it holds; another reads the certificate the
// issuer's service publishes with its CRL, at its next round (orgLink
// issuing, orgenrol serveWait).
func newGroupsNext(added []string) string {
	gs := strings.Join(added, ",")
	return fmt.Sprintf("New groups the issuer issues: %s. Add a machine to them here at once: nfltr machines add <name> --group %s\nOn another machine of the organisation the same command works once this issuer's service has published the renewal, within 10 seconds while it runs (nfltr org status says whether it does).\n", gs, gs)
}

// renewHere renews the issuer with the root on this machine: the request
// and the log's pins read under the lock s holds, the root's two
// signatures with it released, the answer installed under it again. It
// returns the store locked again and the issuer as it is then.
func renewHere(s *orgissuer.Store, iss *orgpki.Issuer, gs []string, widen bool, e env) (*orgissuer.Store, *orgpki.Issuer, error) {
	req, err := iss.RenewalRequest(gs)
	if err != nil {
		return s, nil, err
	}
	lines, err := s.Lines()
	if err != nil {
		return s, nil, err
	}
	pins, err := orgpki.ReadPins(lines)
	if err != nil {
		return s, nil, err
	}
	if err := refuseRevoked(s, pins); err != nil {
		return s, nil, err
	}
	held, err := s.ReadIssuers()
	if err != nil {
		return s, nil, err
	}
	s.Unlock()
	ans, err := func() (orgpki.IssuerRenewal, error) {
		keys, err := rootKeysOf(pins.RootKind, e)
		if err != nil {
			return orgpki.IssuerRenewal{}, err
		}
		root, err := keys.OpenBatch(pins.RootLabel, pins.Root.PublicKey, "renew the issuer (30 days) and checkpoint the audit log", renewalSignatures(held))
		if errors.Is(err, os.ErrNotExist) {
			err = fmt.Errorf("%w: the root is not on this machine; renew from the root's: nfltr org issuer renew --request-out FILE here, nfltr org issuer sign --request FILE there, nfltr org issuer renew --answer FILE here", err)
		}
		if err != nil {
			return orgpki.IssuerRenewal{}, err
		}
		defer func() { _ = root.Close() }()
		// The groups are the owner's here (--groups, or the issuer's own).
		return signRenewal(pins, root, req, widen, held, e.now())
	}()
	s2, lerr := orgissuer.Lock(e.dir)
	if lerr != nil {
		return nil, nil, errors.Join(err, lerr)
	}
	if err != nil {
		return s2, nil, err
	}
	if iss, err = s2.Open(); err != nil {
		return s2, nil, err
	}
	return s2, iss, install(s2, iss, ans, e.now())
}

// signRenewal is the root's answer to req and, when the root's machine
// holds a CRL of issuers (held), that CRL re-signed with it: its NextUpdate
// the new delegation's end, so it is current for as long as any issuer
// certificate counts (spec/orgmove/OrgHosted.tla Renew, RootCRLCurrent;
// one more root signature once an issuer was revoked). root is opened
// for renewalSignatures(held): one approval for them all (OneTouchRenew).
func signRenewal(pins orgpki.Pins, root crypto.Signer, req orgpki.IssuerRenewalRequest, widen bool, held []byte, now time.Time) (orgpki.IssuerRenewal, error) {
	ans, err := orgpki.SignIssuerRenewal(pins, root, req, widen, now)
	if err != nil || held == nil {
		return ans, err
	}
	ans.Issuers, err = orgpki.SignIssuerCRL(pins.Root, root, held, nil, now)
	return ans, err
}

// renewalSignatures is how many root signatures signRenewal makes.
func renewalSignatures(held []byte) int {
	if held == nil {
		return 2
	}
	return 3
}

// install keeps a renewal's answer: the certificate, and the CRL of
// issuers it carries when newer than the one held (the issuer service
// publishes it with the root). Callers hold s.
func install(s *orgissuer.Store, iss *orgpki.Issuer, ans orgpki.IssuerRenewal, now time.Time) error {
	if err := iss.InstallRenewal(ans, now); err != nil {
		return err
	}
	if ans.Issuers == nil {
		return nil
	}
	return s.TakeIssuers(iss.Root(), ans.Issuers)
}

// issuerSign is the root's machine's side: the request checked against
// this machine's copy of the organisation's log, the answer signed by the
// root primary under one approval (answerRenewal).
func issuerSign(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org issuer sign", flag.ContinueOnError)
	reqIn := fs.String("request", "", "the issuer's renewal request from `FILE` (- for stdin), from nfltr org issuer renew --request-out (required)")
	ansOut := fs.String("answer-out", "-", "write the answer to `FILE` (- for stdout), for nfltr org issuer renew --answer")
	groups := fs.String("groups", "", "sign a request whose `groups` go beyond those of the last certificate the root signed for the issuer: name them all, as the request does")
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	if *reqIn == "" || fs.NArg() != 0 {
		return usageError{errors.New(issuerUsage)}
	}
	data, err := readIn(*reqIn, e)
	if err != nil {
		return err
	}
	var req orgpki.IssuerRenewalRequest
	if err := decodeStrict(data, &req); err != nil {
		return fmt.Errorf("not a request of nfltr org issuer renew --request-out: %w", err)
	}
	widen := *groups != ""
	if want := splitList(*groups); widen && !sameSet(want, req.Groups) {
		return fmt.Errorf("the request asks for groups %s, not --groups %s: nothing was signed", strings.Join(req.Groups, ","), strings.Join(want, ","))
	}
	pins, ans, err := answerRenewal(e, req, widen)
	if err != nil {
		return err
	}
	out, _ := json.Marshal(ans)
	if err := writeOut(*ansOut, append(out, '\n'), e); err != nil {
		return err
	}
	fmt.Fprintf(e.stderr, "signed: organisation %s's issuer, groups %s, 30 days (%s); checkpoint of log head %s.\nOn the issuer's machine: nfltr org issuer renew --answer FILE\n",
		pins.OrgID, strings.Join(req.Groups, ","), sinceLast(pins.LastIssuer(), req.Groups), req.Head)
	return nil
}

// sinceLast is what a renewal for groups changes of last, the newest certificate
// of the issuer this machine knows of (its record may have been damaged).
func sinceLast(last *x509.Certificate, groups []string) string {
	was := last.Subject.OrganizationalUnit
	without := func(a, b []string) string {
		return strings.Join(slices.DeleteFunc(slices.Sorted(slices.Values(a)), func(g string) bool { return slices.Contains(b, g) }), ",")
	}
	var diff []string
	if added := without(groups, was); added != "" {
		diff = append(diff, added+" new")
	}
	if gone := without(was, groups); gone != "" {
		diff = append(diff, gone+" no longer in it")
	}
	if diff == nil {
		diff = []string{"nothing changed"}
	}
	return fmt.Sprintf("%s since the newest certificate of it on record here, %s", strings.Join(diff, ", "), orgpki.SignedOn(last))
}

// answerRenewal is the root's machine's answer to req: checked against
// this machine's copy of the organisation's log (a moved organisation's
// tombstone pins its root and issuer), the last certificate the root signed
// for that issuer (orgissuer LastSigned: the log here ends at the move) and
// its CRL of issuers, before the root is asked; signed by
// the root under one approval (Touch ID or passphrase, once), and kept:
// this machine's log does not record a remote renewal, the root's record
// of what it signed does, so a revoke lists it (OrgHosted.tla Renew,
// mutant sign-forgets); the re-signed CRL of issuers is kept here too.
func answerRenewal(e env, req orgpki.IssuerRenewalRequest, widen bool) (orgpki.Pins, orgpki.IssuerRenewal, error) {
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return orgpki.Pins{}, orgpki.IssuerRenewal{}, err
	}
	lines, err := s.Lines()
	var pins orgpki.Pins
	var held []byte
	if err == nil {
		if pins, err = orgpki.ReadPins(lines); err == nil {
			if err = refuseRevoked(s, pins); err == nil {
				held, err = s.ReadIssuers()
			}
			if err == nil {
				err = checkRenewal(s, &pins, req, widen)
			}
		}
	}
	s.Unlock()
	if err != nil {
		return pins, orgpki.IssuerRenewal{}, err
	}
	keys, err := rootKeysOf(pins.RootKind, e)
	if err != nil {
		return pins, orgpki.IssuerRenewal{}, err
	}
	summary := fmt.Sprintf("renew organisation %s's issuer (groups %s, 30 days) and checkpoint its log head %.16s", pins.OrgID, strings.Join(req.Groups, ","), req.Head)
	if held != nil {
		summary += ", and re-sign its CRL of issuers"
	}
	root, err := keys.OpenBatch(pins.RootLabel, pins.Root.PublicKey, summary, renewalSignatures(held))
	if err != nil {
		return pins, orgpki.IssuerRenewal{}, err
	}
	ans, err := signRenewal(pins, root, req, widen, held, e.now())
	err = errors.Join(err, root.Close())
	if err != nil {
		return pins, orgpki.IssuerRenewal{}, err
	}
	if s, err = orgissuer.Lock(e.dir); err != nil {
		return pins, orgpki.IssuerRenewal{}, err
	}
	defer s.Unlock()
	err = s.KeepSigned(ans.Cert)
	if err == nil && ans.Issuers != nil {
		err = s.TakeIssuers(pins.Root, ans.Issuers)
	}
	return pins, ans, err
}

// checkRenewal takes the last certificate the root signed for the issuer
// into pins and checks req against it. A record that cannot say which one
// that is (orgissuer.ErrSignedDamaged) is no reason to sign, nor to stop
// for good: the person names every group, and the certificate signed then
// is the record's newest. Callers hold s.
func checkRenewal(s *orgissuer.Store, pins *orgpki.Pins, req orgpki.IssuerRenewalRequest, widen bool) error {
	last, err := s.LastSigned(*pins)
	if err != nil && !errors.Is(err, orgissuer.ErrSignedDamaged) {
		return err
	}
	pins.Last = last
	if cerr := pins.CheckRenewal(req, widen || err != nil); cerr != nil || err == nil || widen {
		return cerr
	}
	gs := strings.Join(slices.Sorted(slices.Values(req.Groups)), ",")
	return fmt.Errorf("%w: %s does not say what the root signed last for this issuer: %w; nothing was signed. The request asks for groups %s: if each of them is meant, name them all: nfltr org issuer sign --request FILE --groups %s", orgpki.ErrRefused, s.Path(orgissuer.SignedFile), err, gs, gs)
}

// refuseRevoked: the root renews no issuer its CRL of issuers (nfltr org
// issuer revoke) lists. Callers hold s.
func refuseRevoked(s *orgissuer.Store, pins orgpki.Pins) error {
	issuers, err := s.ReadIssuers()
	if err != nil {
		return err
	}
	return orgpki.RefuseRevoked(issuers, pins.Issuer)
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func readIn(name string, e env) ([]byte, error) {
	if name == "-" {
		return io.ReadAll(io.LimitReader(e.stdin, maxRenewFile))
	}
	return readLimited(name, maxRenewFile)
}

func writeOut(name string, data []byte, e env) error {
	if name == "-" {
		_, err := e.stdout.Write(data)
		return err
	}
	return atomicfile.Write(name, data, 0o600)
}

func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}
