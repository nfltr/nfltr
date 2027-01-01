// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// A removal in effect (the hosted signer's spec, HostedRemove.tla
// RemoveReturns): in a hosted organisation members admit a hosted
// certificate under the relay's hosted signer's stamp over the issuer's
// CRL, so nfltr people remove succeeds only once that signer returns a
// stamp over the removal's CRL number (or a newer one). Until then the
// removal is pending: kept in removalsPending, so running the same command
// again asks for the stamp only, safe to interrupt.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// stampAsker is the relay's hosted signer (mailboxclient.Client).
type stampAsker interface {
	OrgHostedVersion(ctx context.Context, orgID string) ([]byte, error)
	OrgHostedAskStamp(ctx context.Context, orgID string, n int64) (orghosted.StampAnswer, error)
}

// stampWait bounds the wait for the stamp (the issuer puts its CRL on the
// relay within minutes); stampRetry is the pause between questions.
var (
	stampWait  = 2 * time.Minute
	stampRetry = 3 * time.Second
)

// removalsPending names the file of removals not yet in effect, by person.
const removalsPending = "removals-pending.json"

// pendingRemoval is a removal begun here: CRL 0 until its act is done
// (beginRemoval), then the CRL its stamp waits for.
type pendingRemoval struct {
	Org string `json:"org"`
	CRL int64  `json:"crl"`
}

// beginRemoval keeps that person's removal begins, before its first change;
// begun: it was kept already, by a run that did not end. So the next run
// finishes it also when only the stamp is left.
func beginRemoval(e env, person string) (begun bool, err error) {
	m := readPending(e)
	if _, begun = m[person]; begun {
		return true, nil
	}
	m[person] = pendingRemoval{}
	return false, writePending(e, m)
}

// endRemoval forgets person's removal: in effect, or nothing was done.
func endRemoval(e env, person string) error {
	m := readPending(e)
	delete(m, person)
	return writePending(e, m)
}

func readPending(e env) map[string]pendingRemoval {
	m := map[string]pendingRemoval{}
	if b, err := os.ReadFile(filepath.Join(e.dir, removalsPending)); err == nil { // #nosec G304 -- the config directory's own file
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func writePending(e env, m map[string]pendingRemoval) error {
	p := filepath.Join(e.dir, removalsPending)
	if len(m) == 0 {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return atomicfile.Write(p, b, 0o600)
}

// removalOrg is the organisation this machine acts in.
func removalOrg(e env) (string, error) {
	if onRootMachine(e) {
		v, err := readRoot(e)
		return v.pins.OrgID, err
	}
	v, err := readSelf(e)
	return v.pins.OrgID, err
}

// stampRemoval is people remove's last step for r: nothing when the relay
// holds no version of the organisation (not hosted: members check the
// issuer's own CRL), else the stamp, kept pending first.
func stampRemoval(e env, r orgpki.Removal, by time.Time) error {
	if r.CRL == 0 {
		return endRemoval(e, r.Person)
	}
	org, err := removalOrg(e)
	if err != nil {
		return err
	}
	p := pendingRemoval{Org: org, CRL: r.CRL}
	sa, err := stampAskerOf(e)
	if err != nil {
		return err
	}
	if sa == nil {
		return endRemoval(e, r.Person)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	sd, err := sa.OrgHostedVersion(ctx, org)
	cancel()
	if err == nil && sd == nil {
		return endRemoval(e, r.Person)
	}
	m := readPending(e)
	m[r.Person] = p
	if err := writePending(e, m); err != nil {
		return err
	}
	return awaitStamp(e, sa, r.Person, p, by)
}

func stampAskerOf(e env) (stampAsker, error) {
	mb, err := e.mailbox()
	if err != nil {
		return nil, err
	}
	sa, _ := mb.(stampAsker)
	return sa, nil
}

// awaitStamp asks the relay's hosted signer for a stamp over p's CRL
// until it answers or stampWait passes; on success the removal is no
// longer pending. by, when set, is when the asker must know (a dashboard's
// request): it waits no longer, and at least one question long.
func awaitStamp(e env, sa stampAsker, person string, p pendingRemoval, by time.Time) error {
	wait := stampWait
	if !by.IsZero() {
		wait = min(wait, max(by.Sub(e.now()), stampRetry))
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	for {
		a, err := sa.OrgHostedAskStamp(ctx, p.Org, p.CRL)
		if err == nil {
			var s orghosted.Stamp
			_ = json.Unmarshal(a.Stamp.Body, &s)
			if err := endRemoval(e, person); err != nil {
				return err
			}
			fmt.Fprintf(e.stdout, "in effect: the relay's hosted signer stamped the issuer's CRL %d; every member refuses %s's machines from its next check, at the latest %v from now\n", s.Number, person, orghosted.StampLife)
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s is removed at the issuer (its CRL %d lists every machine of theirs) but NOT YET IN EFFECT: the relay's hosted signer has not stamped that CRL (%v), so with the root's machine off members may admit them for up to %v more. Keep the issuer running (nfltr org status says whether it reaches the relay), then run: nfltr people remove %s", person, p.CRL, err, orghosted.DelegationLife, person)
		case <-time.After(stampRetry):
		}
	}
}

// finishPending is people remove of a person whose removal is pending:
// the stamp only (ok false: none pending, or its act is not done).
func finishPending(e env, person string, by time.Time) (bool, error) {
	p, ok := readPending(e)[person]
	if !ok || p.CRL == 0 {
		return false, nil
	}
	sa, err := stampAskerOf(e)
	if err != nil {
		return true, err
	}
	if sa == nil {
		return true, errors.New("this relay client asks no hosted signer for a stamp")
	}
	fmt.Fprintf(e.stdout, "%s is removed at the issuer; asking the relay's hosted signer to stamp the issuer's CRL %d\n", person, p.CRL)
	return true, awaitStamp(e, sa, person, p, by)
}
