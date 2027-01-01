// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

// The hosted issuer's re-date on the root's machine (relay server
// spec/HostedIssuer Redate): nfltr org delegate --redate by hand, and
// nfltr up (KeepRedated) on its own while it runs, so the relay's hosted
// signer renews members while this machine is off, up to the horizon the
// root signed. A re-date never changes a version's content; it refuses to
// extend one that lists a member the issuer has revoked since, or holds an
// access rule removed since (only the root signs that change: nfltr org
// delegate).

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// HostedRelay is the relay's hosted signer (mailboxclient.Client).
type HostedRelay interface {
	OrgHostedDelegate(ctx context.Context, orgID string) (ed25519.PublicKey, error)
	PutOrgHostedVersion(ctx context.Context, orgID string, sd []byte) error
}

// ErrNotHosted: no version or no re-date key here (nfltr org delegate
// makes both).
var ErrNotHosted = errors.New("no hosted version here: the root signs the first (nfltr org delegate)")

// The re-date's pace while nfltr up runs: it looks every redateEvery and
// re-dates once the version ends within redateDue, so a machine off for
// up to DelegationLife less a day leaves its members renewing.
const (
	redateEvery = time.Hour
	redateDue   = orghosted.DelegationLife - 24*time.Hour
)

const pemRedate = "NFLTR ORG REDATE KEY"

// RedateHosted re-dates the last version the root signed in issuer
// directory dir: its content unchanged, ending DelegationLife after now,
// never past its horizon, signed with the re-date key (no root) and given
// to the relay. due > 0: only when it ends within due ("" when not yet).
// It returns what it did.
func RedateHosted(dir string, mb orgenrol.Mailbox, now time.Time, due time.Duration) (string, error) {
	if !hostedHere(dir) {
		return "", ErrNotHosted
	}
	s, err := orgissuer.Lock(dir)
	if err != nil {
		return "", err
	}
	defer s.Unlock()
	b, err := os.ReadFile(s.Path(orgissuer.VersionFile)) // #nosec G304 -- the issuer's own directory
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNotHosted
	}
	if err != nil {
		return "", err
	}
	var sd orghosted.SignedDelegation
	var d orghosted.Delegation
	if err := json.Unmarshal(b, &sd); err != nil {
		return "", fmt.Errorf("%s: %w", orgissuer.VersionFile, err)
	}
	if err := json.Unmarshal(sd.Body, &d); err != nil {
		return "", fmt.Errorf("%s: %w", orgissuer.VersionFile, err)
	}
	if _, err := os.Stat(s.Path(orgissuer.RedateKeyFile)); err != nil {
		return "", ErrNotHosted
	}
	rk, err := RedateKey(s.Path(orgissuer.RedateKeyFile))
	if err != nil {
		return "", err
	}
	if !now.Before(d.Horizon) {
		return "", fmt.Errorf("version %d is past its horizon (%s): the root signs a new one (nfltr org delegate on this machine)", d.Number, d.Horizon.UTC().Format(time.RFC3339))
	}
	iss, err := s.Open()
	if err != nil {
		return "", err
	}
	if c, err := since(iss, d, rk.Public(), now); err != nil {
		return "", err
	} else if c.revoked > 0 {
		return "", fmt.Errorf("version %d still lists %d member(s) removed since, pending root signature: not re-dated; the root signs a new version (nfltr org delegate on this machine)", d.Number, c.revoked)
	} else if c.rules > 0 {
		return "", fmt.Errorf("version %d still holds %d access rule(s) removed since, pending root signature: not re-dated; the root signs a new version (nfltr org delegate on this machine)", d.Number, c.rules)
	}
	hr, ok := mb.(HostedRelay)
	if !ok {
		return "", errors.New("this relay client has no hosted signer")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := os.Stat(s.Path(orgissuer.VersionFile) + unsentSuffix); err == nil { // the relay goes by an older version until it has this one
		if err := GiveVersion(ctx, hr, s.Path(orgissuer.VersionFile), d.OrgID, b); err != nil {
			return "", err
		}
		return fmt.Sprintf("version %d, which the relay had not taken, is with it now", d.Number), nil
	}
	cur := d.End
	if sd.Redate != nil {
		cur = sd.Redate.End
	}
	if due > 0 && cur.Sub(now) > due {
		return "", nil
	}
	end := now.Add(orghosted.DelegationLife)
	if end.After(d.Horizon) {
		end = d.Horizon
	}
	if !end.After(cur) {
		return fmt.Sprintf("version %d already ends %s", d.Number, cur.UTC().Format(time.RFC3339)), nil
	}
	rsd, err := orgpki.RedateDelegation(rk, orghosted.SignedDelegation{Body: sd.Body, Sig: sd.Sig}, end)
	if err != nil {
		return "", err
	}
	nb, err := json.Marshal(rsd)
	if err != nil {
		return "", err
	}
	if err := GiveVersion(ctx, hr, s.Path(orgissuer.VersionFile), d.OrgID, nb); err != nil {
		return "", err
	}
	return fmt.Sprintf("re-dated: version %d, content unchanged, until %s (its horizon %s)", d.Number, end.UTC().Format(time.RFC3339), d.Horizon.UTC().Format(time.RFC3339)), nil
}

// unsentSuffix marks, beside orgissuer.VersionFile, that the relay has not
// taken the version in it.
const unsentSuffix = ".unsent"

// GiveVersion keeps the signed version b at path, the issuer's
// orgissuer.VersionFile, and gives it to the relay's hosted signer. One the
// relay did not take is marked, and RedateHosted gives it again. Once taken,
// this machine's own part in the organisation takes it too, so the next
// checkpoint it signs names it whatever the relay shows it (relay
// spec/rootheld/RulesFloor.tla RootSign).
func GiveVersion(ctx context.Context, hr HostedRelay, path, orgID string, b []byte) error {
	if err := atomicfile.Write(path+unsentSuffix, nil, 0o600); err != nil {
		return err
	}
	if err := atomicfile.Write(path, b, 0o600); err != nil {
		return err
	}
	if err := hr.PutOrgHostedVersion(ctx, orgID, b); err != nil {
		return fmt.Errorf("the relay did not take the version (nfltr up on this machine gives it again within the hour): %w", err)
	}
	if err := os.Remove(path + unsentSuffix); err != nil {
		return err
	}
	noteVersion(filepath.Join(filepath.Dir(path), "machine"), b)
	return nil
}

// noteVersion has the machine in dir take the version b. Best effort: one
// that did not join signs no checkpoint, and one that has not renewed into a
// rotated root yet learns it from the relay, as every admin machine does
// before it signs.
func noteVersion(dir string, b []byte) {
	var sd orghosted.SignedDelegation
	if json.Unmarshal(b, &sd) != nil {
		return
	}
	if m, err := orgmachine.Open(dir); err == nil {
		_, _ = m.TakeDelegation(sd)
	}
}

// hostedHere reports whether dir holds a hosted version: checked before
// orgissuer.Lock, which makes the directory (nfltr up runs the re-date on
// every machine, a member's too).
func hostedHere(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, orgissuer.VersionFile))
	return err == nil
}

// changes is what the issuer changed since a version the root signed.
type changes struct {
	revoked int // members it lists, not revoked, that the issuer has revoked since (its CRL lists them now)
	joined  int // live members it does not list
	rules   int // access rules it holds that the issuer's do not
}

// since is changes since version d.
func since(iss *orgpki.Issuer, d orghosted.Delegation, redate crypto.PublicKey, now time.Time) (c changes, err error) {
	now2, err := iss.HostedDelegation(d.Number, d.Delegate, redate, now)
	if err != nil {
		return c, err
	}
	has := func(l [][]byte, e []byte) bool {
		return slices.ContainsFunc(l, func(x []byte) bool { return bytes.Equal(x, e) })
	}
	for _, e := range now2.CRL {
		if has(d.Entries, e) && !has(d.CRL, e) {
			c.revoked++
		}
	}
	for _, e := range now2.Entries {
		if !has(d.Entries, e) {
			c.joined++
		}
	}
	was, err := rulesOf(d.Policy)
	if err != nil {
		return c, err
	}
	is, err := rulesOf(now2.Policy)
	if err != nil {
		return c, err
	}
	for _, r := range was {
		if !slices.Contains(is, r) {
			c.rules++
		}
	}
	return c, nil
}

// rulesOf is the access rules of a version's policy (none: no rules).
func rulesOf(policy json.RawMessage) ([]orgid.Rule, error) {
	if len(policy) == 0 {
		return nil, nil
	}
	var sp orgid.SignedPolicy
	var p orgid.Policy
	if err := errors.Join(json.Unmarshal(policy, &sp), json.Unmarshal(sp.Body, &p)); err != nil {
		return nil, fmt.Errorf("the version's access rules: %w", err)
	}
	return p.Rules, nil
}

// HostedStatus is nfltr org status's hosted line for the issuer in dir
// ("" when the organisation is not hosted), its problem (the command that
// fixes it) and its warning: members who joined since the version, whom
// the relay does not renew until the root signs the next one.
func HostedStatus(dir string, now time.Time) (line, warning string, problem error) {
	if !hostedHere(dir) {
		return "", "", nil
	}
	s, err := orgissuer.Lock(dir)
	if err != nil {
		return "", "", err
	}
	defer s.Unlock()
	b, err := os.ReadFile(s.Path(orgissuer.VersionFile)) // #nosec G304 -- the issuer's own directory
	if errors.Is(err, os.ErrNotExist) {
		return "", "", nil
	}
	var sd orghosted.SignedDelegation
	var d orghosted.Delegation
	if err == nil {
		err = errors.Join(json.Unmarshal(b, &sd), json.Unmarshal(sd.Body, &d))
	}
	if err != nil {
		return "", "", fmt.Errorf("%s: %w", orgissuer.VersionFile, err)
	}
	until := d.End
	if sd.Redate != nil {
		until = sd.Redate.End
	}
	line = fmt.Sprintf("hosted: version %d, the relay renews %d members until %s (horizon %s)", d.Number, len(d.Entries), until.UTC().Format(time.RFC3339), d.Horizon.UTC().Format(time.RFC3339))
	rk, err := RedateKey(s.Path(orgissuer.RedateKeyFile))
	if err != nil {
		return line, "", err
	}
	iss, err := s.Open()
	if err != nil {
		return line, "", err
	}
	c, err := since(iss, d, rk.Public(), now)
	switch {
	case err != nil:
		return line, "", err
	case c.revoked > 0:
		problem = fmt.Errorf("%d member(s) removed, pending root signature: version %d still lists them, members and the relay refuse them by the issuer's CRL; nfltr org delegate signs them out", c.revoked, d.Number)
	case c.rules > 0:
		problem = fmt.Errorf("%d access rule(s) removed, pending root signature: version %d still holds them, and the members the relay renews are admitted by them until it ends (%s); nfltr org delegate signs the rules of now", c.rules, d.Number, until.UTC().Format(time.RFC3339))
	case !now.Before(d.Horizon):
		problem = fmt.Errorf("version %d is past its horizon: the relay renews no member; nfltr org delegate", d.Number)
	case !now.Before(until):
		problem = fmt.Errorf("version %d ended at %s: the relay renews no member; nfltr org delegate --redate (nfltr up here does it while it runs)", d.Number, until.UTC().Format(time.RFC3339))
	}
	if c.joined > 0 {
		warning = fmt.Sprintf("%d member(s) joined since version %d: the relay renews them only after nfltr org delegate", c.joined, d.Number)
	}
	return line, warning, problem
}

// KeepRedated re-dates the hosted version in dir (RedateHosted) every
// `every` while ctx lasts, logging each re-date and each new refusal
// (with the command that fixes it) once.
func KeepRedated(ctx context.Context, dir string, mb orgenrol.Mailbox, logger *slog.Logger, now func() time.Time, every time.Duration) {
	last := ""
	for {
		did, err := RedateHosted(dir, mb, now(), redateDue)
		switch {
		case errors.Is(err, ErrNotHosted):
		case err != nil:
			if err.Error() != last {
				logger.Warn("org issuer: the hosted version is not re-dated", "error", err)
			}
			last = err.Error()
		case did != "":
			logger.Info("org issuer: " + did)
			last = ""
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// RedateKey is the re-date key at path, made (ECDSA P-256, 0600) when
// there is none.
func RedateKey(path string) (crypto.Signer, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the issuer's own directory
	if errors.Is(err, os.ErrNotExist) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, err
		}
		return k, atomicfile.Write(path, pem.EncodeToMemory(&pem.Block{Type: pemRedate, Bytes: der}), 0o600)
	}
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != pemRedate {
		return nil, fmt.Errorf("%s: not a re-date key", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: not a signing key", path)
	}
	return signer, nil
}
