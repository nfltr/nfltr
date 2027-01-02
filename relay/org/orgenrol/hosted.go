// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

// Members renew through the relay (the relay server's
// spec/HostedIssuer): when the organisation issuer does not answer a
// renewal, the relay's hosted signer renews the machine's certificate
// under the newest delegation the root signed, same key and names; and
// every machine follows the relay's newest delegation, so it checks a
// hosted member's certificate against it (orgid.Verifier.UseHosted).

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// HostedRelay is the relay's hosted signer (mailboxclient.Client's
// OrgHostedVersion and OrgHostedRenew). A Mailbox without it renews only
// through the issuer.
type HostedRelay interface {
	OrgHostedVersion(ctx context.Context, orgID string) ([]byte, error)
	OrgHostedRenew(ctx context.Context, orgID string, cert []byte) ([]byte, error)
}

// errNoHosted: the relay has no hosted signer for this organisation.
var errNoHosted = errors.New("the relay holds no delegation of this organisation")

// renewHosted renews cur, key's certificate, through the relay's hosted
// signer, and installs it (orgmachine.InstallHosted checks it).
func (k Keeper) renewHosted(ctx context.Context, cur *x509.Certificate, key ed25519.PrivateKey) error {
	hr, ok := k.Mailbox.(HostedRelay)
	if !ok {
		return errNoHosted
	}
	m := k.Machine
	sd, stamp, err := askHosted(ctx, hr, k.Mailbox, m.OrgID())
	if err != nil {
		return err
	}
	if _, err := m.TakeDelegation(sd); err != nil {
		return err
	}
	_ = takeStamp(stamp, m, k.Now()) // the renewal is checked under the stamp (orgid stampOK); a refused one is the check's error
	der, err := hr.OrgHostedRenew(ctx, m.OrgID(), cur.Raw)
	if err != nil {
		return err
	}
	return m.InstallHosted(der, sd, key, k.Now())
}

// askHosted reads the relay's newest stamp (nil: none, or stampErr) and
// then its newest version, in this order: a version the root signs between
// the two answers is then in the second, and never leaves m with a stamp
// that names a version it does not hold (the relay server's
// spec/HostedIssuer/HostedRules.tla AskFirst, AskSecond; NoGap).
func askHosted(ctx context.Context, hr HostedRelay, mb Mailbox, orgID string) (sd orghosted.SignedDelegation, stamp hostedStamp, err error) {
	if hs, ok := mb.(HostedStamps); ok {
		stamp.body, stamp.err = hs.OrgHostedStamp(ctx, orgID)
	}
	sd, err = hostedVersion(ctx, hr, orgID)
	return sd, stamp, err
}

// hostedStamp is the relay's answer to a question for its stamp.
type hostedStamp struct {
	body []byte
	err  error
}

func hostedVersion(ctx context.Context, hr HostedRelay, orgID string) (orghosted.SignedDelegation, error) {
	b, err := hr.OrgHostedVersion(ctx, orgID)
	if err != nil {
		return orghosted.SignedDelegation{}, err
	}
	if b == nil {
		return orghosted.SignedDelegation{}, errNoHosted
	}
	var sd orghosted.SignedDelegation
	if err := json.Unmarshal(b, &sd); err != nil {
		return orghosted.SignedDelegation{}, err
	}
	return sd, nil
}

// HostedStamps is the relay's hosted signer's stamp over the issuer's CRL
// (mailboxclient.Client's OrgHostedStamp).
type HostedStamps interface {
	OrgHostedStamp(ctx context.Context, orgID string) ([]byte, error)
}

// takeStamp takes the stamp the relay answered (the relay server's
// spec/HostedIssuer/HostedRemove.tla PeerTake); none held there is no
// error (the organisation is not hosted, or the issuer has not put its
// CRL yet).
func takeStamp(s hostedStamp, m *orgmachine.Machine, now time.Time) error {
	if s.err != nil || s.body == nil {
		return s.err
	}
	var a orghosted.StampAnswer
	if err := json.Unmarshal(s.body, &a); err != nil {
		return err
	}
	return m.TakeStamp(a, now)
}

// followHosted takes the relay's newest delegation and stamp every interval
// (HostedIssuer.tla PeerTake: a newer one only; a refused one changes
// nothing) until ctx ends. A stamp that names a newer version than the
// relay gives is taken: this machine admits no hosted member until that
// version comes (orgid.Verifier.HostedBehind), and asks on. A checkpoint
// that names a newer version than m holds has it ask at once, once for each
// number, so an honest relay's machine waits for no interval.
func followHosted(ctx context.Context, mb Mailbox, m *orgmachine.Machine, every time.Duration, log *slog.Logger) {
	hr, ok := mb.(HostedRelay)
	if !ok {
		return
	}
	var asked int64 // the version last asked for because m was shown it
	for {
		changed := m.Changed()
		if sd, stamp, err := askHosted(ctx, hr, mb, m.OrgID()); err == nil {
			if _, err := m.TakeDelegation(sd); err != nil {
				log.Warn("org: the relay's delegation of the hosted issuer is refused", "error", err)
			}
			if err := takeStamp(stamp, m, time.Now()); err != nil {
				log.Warn("org: the relay's stamp of the organisation's rules and CRL is refused: the machines the relay renews are admitted by no access rule once the stamp held is an hour old, and not at all once it is a day old", "error", err)
			} else if named, held := m.Verifier().HostedBehind(time.Now()); named > 0 {
				log.Warn("org: the relay says the root signed newer access rules and members than the ones it gives this machine: the machines the relay renews are refused until it gives them", "named", named, "held", held)
			}
		}
		t := time.NewTimer(every)
		for wait := true; wait; {
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
				wait = false
			case <-changed:
				changed = m.Changed()
				if n := m.Verifier().Newest().Version; n > asked && m.VersionBehind() {
					asked, wait = n, false
				}
			}
		}
		t.Stop()
	}
}
