// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr people remove on an admin's machine, wherever the
// organisation's issuer runs (as nfltr machines add and revoke): the machine's organisation key signs the issuer's
// people act (relay orgpki SignPeople with its certificate,
// BIND:people.admin) and, for a removal, the member log's person-remove
// (orgLink.append). Who may is the issuer's and the log's rule, unchanged
// (relay spec/people/People.tla Allowed: an admin removes or cancels a
// member's; the owner anyone's); the CLI checks it first so a refusal names
// the admins. No root signature: an admin holds none.

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// onRootMachine reports whether e is the machine holding the root and the
// issuer's log (nfltr org init's, after a move too): people acts there are
// the root's (ownerAct).
func onRootMachine(e env) bool { return orgissuer.Exists(e.dir) }

// adminPeopleAct sends a (a removal or a cancel) signed by this member
// machine's key, after checking in the member log that the machine is an
// admin's and the person no admin.
func adminPeopleAct(e env, a orgpki.PeopleAct) (changed, error) {
	m, err := orgmachine.Open(filepath.Join(e.dir, "machine"))
	if err != nil || !m.HoldsLog() {
		return changed{}, errNoIssuer(e.dir)
	}
	o, err := linkOf(e, m)
	if err != nil {
		return changed{}, err
	}
	st := o.l.State()
	if _, admin := st.Admins[o.id]; !admin {
		return changed{}, askAdmin(st, m.OrgID(), "only an admin or the owner may "+a.Act+" "+a.Person)
	}
	for _, ad := range st.Admins {
		if ad.Person == a.Person {
			return changed{}, fmt.Errorf("%s is an admin: only the owner may %s them (nfltr people on the root's machine)", a.Person, a.Act)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), orgenrol.AnswerWait+30*time.Second)
	defer cancel()
	v, err := readMember(ctx, e)
	if err != nil {
		return changed{}, err
	}
	cert, err := v.id.Certificate()
	if err != nil {
		return changed{}, err
	}
	key, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return changed{}, errors.New("this machine's organisation key cannot sign")
	}
	a.OrgID, a.Head = v.pins.OrgID, v.st.Head // the issuer refuses an act naming a head before the roster's last change
	req, err := orgpki.SignPeople(a, key, cert.Certificate[0], e.now())
	if err != nil {
		return changed{}, err
	}
	if a.Act == orgpki.PeopleCancel { // the member log first (people.do)
		if err := cancelLogged(o.l, a.Person, e.now(), func(c orglog.CodeCancel) error { return o.append(orglog.OpCodeCancel, c, e.now()) }); err != nil {
			return changed{}, err
		}
	}
	r, n, err := orgenrol.SendPeopleAt(ctx, transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember), a.OrgID, req, orgenrol.AnswerWait)
	c := changed{Removal: r, already: errors.Is(err, orgpki.ErrAlready)}
	if err != nil && !c.already || a.Act != orgpki.PeopleRemove {
		return c, err
	}
	l, lerr := readTo(ctx, n, func() (*orglog.Log, error) {
		l, err := orgenrol.ReadLog(ctx, o.mb, m.OrgID(), o.root.PublicKey, 0)
		if err == nil && l == nil {
			err = errors.New("the relay holds no member log")
		}
		return l, err
	})
	if lerr == nil {
		mergeHeld(l, m)
		o.l = l
		if _, held := l.State().Persons[a.Person]; !held {
			return c, err // no person of the log, or removed there before: the issuer's word
		}
		lerr = o.append(orglog.OpPersonRemove, orglog.PersonRemove{Email: a.Person}, e.now())
	}
	if lerr != nil {
		return c, fmt.Errorf("%w: %s is removed at the issuer (the CRL lists every machine), not in the member log; run nfltr people remove %s again to finish it: %w", errHalfDone, a.Person, a.Person, lerr)
	}
	c.logged = 1
	return c, nil
}
