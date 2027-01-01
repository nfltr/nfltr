// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// The root signs what was shown and nothing else (nfltr-relay's
// spec/PeopleRequest.tla SignedAsShown). A plan's words and what applyPlan
// does come from one orgPlan; shownRoot stands between applyPlan and the key,
// reads the very bytes that are to be signed (a signature domain's prefix,
// then JSON) and refuses those that are not of the plan.

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

type shownRoot struct {
	batchSigner
	v      orgNow
	p      orgPlan
	hosted bool
	now    func() time.Time
	until  time.Time // it signs nothing from then on; zero: no end
}

var errNotShown = errors.New("the root was asked to sign something that was not shown: this is a fault of nfltr, please report it; it was not signed")

// Sign refuses a bare digest: nobody can say what it is of.
func (shownRoot) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errNotShown
}

// SignMessage signs msg when the plan holds it (crypto.SignMessage calls it).
func (r shownRoot) SignMessage(rnd io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if !r.until.IsZero() && !r.now().Before(r.until) {
		return nil, errors.New("the request's time is over, so the root signs no more of it: " + askAgain + " for the rest")
	}
	if !r.shows(msg) {
		return nil, errNotShown
	}
	h := opts.HashFunc().New()
	h.Write(msg)
	return r.batchSigner.Sign(rnd, h.Sum(nil), opts)
}

// shows reports whether msg, the bytes under the root's signature, is one of
// the plan's.
func (r shownRoot) shows(msg []byte) bool {
	read := func(prefix string, to any) bool {
		body, ok := bytes.CutPrefix(msg, []byte(prefix))
		return ok && json.Unmarshal(body, to) == nil
	}
	p := r.p
	var a orgpki.PeopleAct
	var pol orgid.Policy
	var en orglog.Entry
	var o orgpki.Order
	switch {
	case read("nfltr-org-people-v1\x00", &a):
		if a.OrgID != r.v.pins.OrgID {
			return false
		}
		switch a.Act {
		case orgpki.PeopleRemove:
			return slices.Contains(p.remove, a.Person)
		case orgpki.PeopleCancel:
			return slices.Contains(p.cancel, a.Person) || slices.Contains(p.remove, a.Person)
		case orgpki.PeopleRole:
			return a.Role == orgpki.RoleMember && slices.Contains(p.demote, a.Person) || a.Role == orgpki.RoleAdmin && slices.Contains(p.promote, a.Person)
		case orgpki.PeopleInvite:
			return slices.ContainsFunc(p.invite, func(x orgFilePerson) bool { return x.Email == a.Person && x.Role == a.Role })
		}
	case read(orgid.PolicyPrefix, &pol):
		want := p.policy
		if want == nil || pol.OrgID != r.v.pins.OrgID {
			return false
		}
		pol.Number = want.Number // the next one, which applyPlan gives it
		return samePolicy(pol, *want)
	case read(orglog.Prefix, &en):
		return r.showsEntry(en)
	case read("nfltr-org-order-v1\x00", &o): // an organisation with no member log
		return o.OrgID == r.v.pins.OrgID &&
			(o.Act == orgpki.ActMoveOrder && r.moves(o.Name, o.Groups) || o.Act == orgpki.ActRevokeOrder && r.ends(o.Name))
	case bytes.HasPrefix(msg, []byte(orghosted.DelegationPrefix)): // the same members and rules, for the relay's hosted signer
		return r.hosted
	}
	return false
}

func (r shownRoot) moves(name string, groups []string) bool {
	return slices.ContainsFunc(r.p.moves, func(m groupMove) bool { return m.name == name && sameSet(m.groups, groups) })
}

func (r shownRoot) ends(name string) bool {
	return slices.ContainsFunc(r.p.end, func(m endedName) bool { return m.name == name })
}

// showsEntry is shows for an entry of the member log.
func (r shownRoot) showsEntry(en orglog.Entry) bool {
	ls := r.v.logged
	if ls == nil || en.Org != ls.Org {
		return false
	}
	p := r.p
	var b struct {
		Key, Person, Machine, Email, Code, Service, Place string
		Groups, Persons                                   []string
	}
	if json.Unmarshal(en.Body, &b) != nil {
		return false
	}
	gone := func(person string) bool { return person != "" && slices.Contains(p.remove, person) }
	switch en.Op {
	case orglog.OpUndelegate:
		who := ls.Admins[b.Key].Person
		return gone(who) || who != "" && slices.Contains(p.demote, who)
	case orglog.OpDelegate:
		id := bodyKeyID(b.Key)
		return slices.Contains(p.promote, b.Person) && ls.Machines[id].Person == b.Person && ls.Machines[id].Machine == b.Machine
	case orglog.OpPersonRemove:
		return gone(b.Email)
	case orglog.OpInvite:
		return slices.ContainsFunc(p.invite, func(x orgFilePerson) bool {
			return x.Email == b.Email && (x.Groups == nil || sameSet(x.Groups, b.Groups))
		})
	case orglog.OpCodeCancel:
		return slices.ContainsFunc(slices.Concat(p.cancel, p.remove), func(who string) bool {
			return slices.Contains(ls.OpenInvites(who, r.now()), b.Code)
		})
	case orglog.OpMachineMove:
		return r.moves(ls.Machines[b.Key].Machine, b.Groups)
	case orglog.OpMachineRemove:
		return r.ends(ls.Machines[b.Key].Machine)
	case orglog.OpApprovers:
		return slices.ContainsFunc(p.approvers, func(a orgid.Approver) bool {
			return a.Where == b.Place && a.Service == b.Service && sameSet(a.People, b.Persons)
		})
	}
	return false
}

// bodyKeyID is the KeyID of an entry's key, "" for none.
func bodyKeyID(key string) string {
	der, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

var _ crypto.MessageSigner = shownRoot{}
