// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr org issuer revoke <issuer key fingerprint>: the root's CRL of
// issuers (relay org/orgpki SignIssuerCRL). On the root's
// machine: every issuer certificate of that key in this machine's log and
// every one it signed for a remote renewal (nfltr org issuer sign),
// added to the CRL of issuers held, under the next Number, signed by the
// root and kept in the issuer directory, then published beside the root
// in the relay (relay org/orgenrol PublishIssuers: the revoked issuer
// would not publish it; a running issuer service keeps it), and machines
// refuse every chain through those certificates and cut their sessions
// under them. A publish that fails exits 1 and says so; the issuer
// service on this machine, if one runs, publishes the kept CRL with the
// root.

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

func issuerRevoke(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org issuer revoke", flag.ContinueOnError)
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageError{errors.New(issuerUsage)}
	}
	fp := fs.Arg(0)
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return err
	}
	lines, err := s.Lines()
	var prev []byte
	var signed []*x509.Certificate
	if err == nil {
		prev, err = s.ReadIssuers()
	}
	if err == nil {
		signed, err = s.Signed()
	}
	s.Unlock()
	if err != nil {
		return err
	}
	pins, err := orgpki.ReadPins(lines)
	if err != nil {
		return err
	}
	all, err := orgpki.IssuerCerts(lines)
	if err != nil {
		return err
	}
	// Every certificate of the key the root signed: in the log, and the
	// remote renewals this machine signed (nfltr org issuer sign).
	var revoke []*x509.Certificate
	seen := map[string]bool{}
	for _, c := range append(all, signed...) {
		if orgid.KeyFingerprint(c.PublicKey) == fp && c.CheckSignatureFrom(pins.Root) == nil && !seen[c.SerialNumber.String()] {
			seen[c.SerialNumber.String()] = true
			revoke = append(revoke, c)
		}
	}
	if len(revoke) == 0 {
		return fmt.Errorf("no issuer certificate of key %s under the current root in this machine's log or signed here: nothing was signed", fp)
	}
	keys, err := rootKeysOf(pins.RootKind, e)
	if err != nil {
		return err
	}
	// The root signs outside the directory's lock (its prompt waits for
	// the owner); the CRL builds on the one held then, and is kept only if
	// that is still the one held.
	root, err := keys.Open(pins.RootLabel, pins.Root.PublicKey, fmt.Sprintf("revoke organisation %s's issuer key %s (%d certificates)", pins.OrgID, fp, len(revoke)))
	if errors.Is(err, os.ErrNotExist) {
		err = fmt.Errorf("%w: the root is not on this machine; revoke from the root's", err)
	}
	if err != nil {
		return err
	}
	der, err := orgpki.SignIssuerCRL(pins.Root, root, prev, revoke, e.now())
	if err != nil {
		return err
	}
	s, err = orgissuer.Lock(e.dir)
	if err != nil {
		return err
	}
	defer s.Unlock()
	held, err := s.ReadIssuers()
	if err != nil {
		return err
	}
	if string(held) != string(prev) {
		return errors.New("the CRL of issuers changed while the root signed: run it again")
	}
	if err := s.WriteIssuers(der); err != nil {
		return err
	}
	serials := make([]string, len(revoke))
	for i, c := range revoke {
		serials[i] = c.SerialNumber.Text(16)
	}
	done := fmt.Sprintf("issuer key %s revoked by the root (certificates %s, the latest until %s)",
		fp, strings.Join(serials, ","), revoke[len(revoke)-1].NotAfter.UTC().Format(time.RFC3339))
	if err := publishIssuers(e, pins.Root, der); err != nil {
		return fmt.Errorf("%s; NOT published (%w): kept here, published with the root by nfltr up on this machine, or run this again", done, err)
	}
	fmt.Fprintf(e.stdout, "%s; published beside the root in the relay\n", done)
	return nil
}

func publishIssuers(e env, root *x509.Certificate, der []byte) error {
	mb, err := e.mailbox()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return orgenrol.PublishIssuers(ctx, transportcli.DeclareOrg(mb, mailboxclient.ShareHolder), root, der, 0)
}
