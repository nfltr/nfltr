// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// The issuer's signed status (spec/orgmove/OrgDash.tla ShownSigned, ShownNotAfterTrue;
// spec/proverif/orgdash.pv queries 1-2, BIND:dash.statussig,
// BIND:dash.notafter): what the dashboard and `nfltr org status --relay`
// show of the organisation (the issuer certificate, its members, its unused
// tokens, the CRL) as the issuer signed it. The relay holds and serves it
// and can withhold or replay one; it cannot make one. The signature is over
// the body's exact bytes, so a browser checks it without re-encoding JSON.

import (
	"cmp"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
)

// statusPrefix is what the status signature covers before the body.
const statusPrefix = "nfltr-org-status-v1\x00"

// MaxStatusMembers bounds the members and tokens a status lists (the rest:
// Truncated); their size has its own bound, 767 KiB of JSON.
const MaxStatusMembers = 2000

// MaxStatusLeft bounds the people whose leaving a status dates (Person.LeftAt),
// the newest: one who left before them is listed as a member with no machine.
const MaxStatusLeft = 200

// maxStatusBody bounds a status's JSON: signed, it goes to the relay in
// base64 in a put of at most 1 MiB (the relay server's maxOrgStatus).
const maxStatusBody = (1<<20 - 1<<10) / 4 * 3

// Status is the issuer's state for its readers.
type Status struct {
	OrgID     string                `json:"org_id"`
	At        time.Time             `json:"at"`
	Head      string                `json:"head"`
	Issuer    []byte                `json:"issuer"` // DER: days left are its NotAfter's, no other field's
	RootFP    string                `json:"root_fp"`
	CRL       StatusCRL             `json:"crl"`
	Members   []StatusMember        `json:"members"`
	Tokens    []StatusToken         `json:"tokens"`
	Renewal   *IssuerRenewalRequest `json:"renewal,omitempty"` // the issuer's request at Head, for the root's machine
	Policy    *orgid.SignedPolicy   `json:"policy,omitempty"`  // the root's access policy (policy.go): the serving agents' rules
	Requests  []StatusGrantRequest  `json:"requests"`          // open grant requests (grant.go)
	Grants    []StatusGrant         `json:"grants"`            // grants in force: their holders present them
	People    []Person              `json:"people"`            // the roster (people.go), removed people included: the relay revokes their machines (the relay server's PersonEnrol spec ApplyStatus)
	Invites   []StatusInvite        `json:"invites"`           // open invites: not redeemed, not expired (people.go)
	Truncated bool                  `json:"truncated,omitempty"`
	// RevokedApps are the apps revoked (RevokeApp); RevokedAll: every
	// revoked name, removed person and revoked app is listed, Truncated or
	// not (a restore from a backup takes them: restore.go).
	RevokedApps []string `json:"revoked_apps,omitempty"`
	RevokedAll  bool     `json:"revoked_all,omitempty"`
	// Host is the machine that holds the issuer (SetHost); zero from an
	// issuer before it told.
	Host StatusHost `json:"host,omitzero"`
	// RecoverySafe: the owner answered that both recovery keys are in a safe
	// place (SetRecoverySafe). It only shows; nil when the issuer is not on
	// the root's machine, or is older than the question.
	RecoverySafe *bool `json:"recovery_safe,omitempty"`
	// MachineLimit is how many machines this issuer lets a member have (the
	// policy's Machines). It only shows; an issuer from before, which holds
	// nobody to the policy's number, leaves it out.
	MachineLimit int `json:"machine_limit,omitempty"`
}

// StatusHost names the machine that holds the organisation's issuer:
// revoked, it could publish nothing more, so nfltr machines revoke refuses
// it. Name is its name in the organisation ("" when it is no member),
// MachineID its relay machine id ("" when it has none).
type StatusHost struct {
	Name      string `json:"name,omitempty"`
	MachineID string `json:"machine_id,omitempty"`
}

// SetHost makes the issuer name h, the machine it runs on, in its status.
func (i *Issuer) SetHost(h StatusHost) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.host = h
}

// SetRecoverySafe makes the issuer say in its status whether the owner
// answered that the recovery keys are safe; nil says nothing.
func (i *Issuer) SetRecoverySafe(safe *bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.recoverySafe = safe
}

// StatusCRL is the issuer's last CRL.
type StatusCRL struct {
	Number     int64     `json:"number"`
	NextUpdate time.Time `json:"next_update"`
}

// StatusMember is an enrolled name: Serial its newest certificate's.
type StatusMember struct {
	Name      string    `json:"name"`
	Serial    string    `json:"serial"`
	Groups    []string  `json:"groups"`
	MachineID string    `json:"machine_id,omitempty"`
	Person    string    `json:"person,omitempty"` // the name's person (PersonOf), "" for none
	NotAfter  time.Time `json:"not_after"`
	Revoked   bool      `json:"revoked,omitempty"`
	Key       string    `json:"key,omitempty"` // the newest leaf's key (orglog.EncodeKey), "" when an earlier issuer signed it
}

// StatusToken is an unused, unexpired token; never its secret.
type StatusToken struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Groups  []string  `json:"groups"`
	Expires time.Time `json:"expires"`
	Person  string    `json:"person,omitempty"` // the person the code is for (MakeDeviceToken's Device), "" for none
}

// StatusInvite is one open invite: its id (the invite key, base64url), the
// person and role it is for, and when it expires.
type StatusInvite struct {
	ID      string    `json:"id"`
	Person  string    `json:"person"`
	Role    string    `json:"role"`
	Expires time.Time `json:"expires"`
}

// SignedStatus is a Status's JSON bytes and the issuer key's signature over
// "nfltr-org-status-v1" NUL and them.
type SignedStatus struct {
	Body []byte `json:"body"`
	Sig  []byte `json:"sig"`
}

// ErrCRLDue: a move since the last CRL; the status is signed only after
// the CRL revoking the moved certificates (Issuer.CRL), so a status never
// shows a move whose old certificates its CRL does not list (the relay server
// spec/GroupMirror.tla Sign: the status and the CRL signed together;
// mutant status-before-crl).
var ErrCRLDue = errors.New("a move is not in a CRL yet: the status is signed after the CRL")

// SignedStatus is this issuer's status at now, signed with its key, with
// the CRL last signed (ErrCRLDue while a move waits for one).
func (i *Issuer) SignedStatus(now time.Time) (SignedStatus, error) {
	req, err := i.RenewalRequest(i.Groups())
	if err != nil {
		return SignedStatus{}, err
	}
	i.mu.Lock()
	if i.moveDue {
		i.mu.Unlock()
		return SignedStatus{}, ErrCRLDue
	}
	st := Status{OrgID: i.orgID, At: now.UTC(), Head: i.head, Issuer: i.cert.Raw, RootFP: orgid.Fingerprint(i.root),
		CRL: StatusCRL{Number: i.crlNumber, NextUpdate: i.crlNext}, Members: []StatusMember{}, Tokens: []StatusToken{}, Renewal: &req, Policy: i.policy}
	st.Host, st.RecoverySafe, st.MachineLimit = i.host, i.recoverySafe, i.machineLimit()
	st.RevokedAll = true
	names := slices.Collect(maps.Keys(i.names))
	slices.SortFunc(names, func(a, b string) int {
		return cmp.Or(revokedFirst(i.names[a].revoked, i.names[b].revoked), strings.Compare(a, b))
	})
	for _, name := range names {
		n := i.names[name]
		if len(st.Members) == MaxStatusMembers {
			st.Truncated, st.RevokedAll = true, !n.revoked
			break
		}
		m := StatusMember{Name: name, Groups: slices.Clone(n.groups), MachineID: n.machineID, Person: n.dev.Person, Revoked: n.revoked}
		if len(n.serials) > 0 {
			m.Serial = n.serials[len(n.serials)-1]
			if c := i.certs[m.Serial]; c != nil {
				m.NotAfter, m.Key = c.notAfter, c.pub
			}
		}
		st.Members = append(st.Members, m)
	}
	for id, t := range i.tokens {
		if len(st.Tokens) == MaxStatusMembers {
			st.Truncated = true
			break
		}
		if !t.void && now.Before(t.expires) && !i.tokenUsed(id, t) {
			st.Tokens = append(st.Tokens, StatusToken{ID: id, Name: t.name, Groups: slices.Clone(t.groups), Expires: t.expires, Person: t.dev.Person})
		}
	}
	var gt bool
	st.Requests, st.Grants, gt = i.statusGrants(now)
	st.Truncated = st.Truncated || gt
	st.People = []Person{}
	for k := range i.denied {
		if app, ok := strings.CutPrefix(k, "app:"); ok {
			st.RevokedApps = append(st.RevokedApps, app)
			continue
		}
		// a removed person an owner's code enrolled: not in the roster
		if email := strings.TrimPrefix(k, "person:"); i.roster.people[email] == nil {
			if len(st.People) == MaxStatusMembers {
				st.Truncated, st.RevokedAll = true, false
				continue
			}
			st.People = append(st.People, Person{Email: email, Removed: true})
		}
	}
	var left map[string]time.Time
	if i.held() {
		left = i.mlog.log.State().LeftAt
	}
	emails := slices.Collect(maps.Keys(i.roster.people))
	slices.SortFunc(emails, func(a, b string) int {
		return cmp.Or(revokedFirst(i.roster.people[a].removed, i.roster.people[b].removed), left[a].Compare(left[b]), strings.Compare(a, b)) // who left last
	})
	for _, email := range emails {
		p := i.roster.people[email]
		if len(st.People) == MaxStatusMembers {
			st.Truncated, st.RevokedAll = true, st.RevokedAll && !p.removed
			break
		}
		st.People = append(st.People, Person{Email: email, Role: p.role, Removed: p.removed, Joined: p.joined, RemovedAt: p.gone})
		if at := left[email]; !p.removed {
			st.People[len(st.People)-1].LeftAt = at
		}
	}
	st.keepLeft(MaxStatusLeft)
	st.Invites = []StatusInvite{}
	for id, inv := range i.roster.invites {
		if len(st.Invites) == MaxStatusMembers {
			st.Truncated = true
			break
		}
		if inv.open(now) {
			st.Invites = append(st.Invites, StatusInvite{ID: id, Person: inv.person, Role: inv.role, Expires: inv.expires})
		}
	}
	key := i.key
	groupStatusLine(st)
	i.mu.Unlock()
	if err := st.fit(maxStatusBody); err != nil {
		return SignedStatus{}, err
	}
	slices.Sort(st.RevokedApps)
	slices.SortFunc(st.People, func(a, b Person) int { return strings.Compare(a.Email, b.Email) })
	slices.SortFunc(st.Members, func(a, b StatusMember) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(st.Tokens, func(a, b StatusToken) int { return strings.Compare(a.ID, b.ID) })
	body, err := json.Marshal(st)
	if err != nil {
		return SignedStatus{}, err
	}
	return SignedStatus{Body: body, Sig: ed25519.Sign(key, append([]byte(statusPrefix), body...))}, nil
}

// fit cuts st's lists until its JSON is at most most bytes: a status the
// relay does not take reaches no member, and their access rules, which it
// carries, lapse. The dates of who left go before anything else. Then what a
// member can add: the passes to other
// organisations, then the open requests, of each those of who has the most of
// them before the others'; then the unused
// tokens and invites, the grants, the members and the people; the revoked
// and the removed last. What is left out is the same at each call, so an unchanged
// organisation's status is not published again.
func (st *Status) fit(most int) error {
	body, err := json.Marshal(st)
	if err != nil {
		return err
	}
	over := len(body) - most
	if over <= 0 {
		return nil
	}
	over -= st.keepLeft(0)
	if over <= 0 {
		return nil
	}
	over += len(`"truncated":true,`)
	st.Truncated = true
	slices.SortFunc(st.Requests, func(a, b StatusGrantRequest) int {
		return cmp.Or(a.At.Compare(b.At), strings.Compare(a.ID, b.ID))
	})
	nth, had := map[string]int{}, map[string]int{}
	for _, r := range st.Requests {
		nth[r.ID] = had[r.VOrg+" "+r.Who]
		had[r.VOrg+" "+r.Who]++
	}
	slices.SortStableFunc(st.Requests, func(a, b StatusGrantRequest) int { return nth[a.ID] - nth[b.ID] })
	slices.SortFunc(st.Tokens, func(a, b StatusToken) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(st.Invites, func(a, b StatusInvite) int { return strings.Compare(a.ID, b.ID) })
	passes := slices.IndexFunc(st.Grants, func(g StatusGrant) bool { return len(g.Cert) == 0 })
	if passes < 0 {
		passes = len(st.Grants)
	}
	turn, gave := map[string]int{}, map[string]int{}
	for _, g := range st.Grants[passes:] {
		turn[g.Request] = gave[g.By]
		gave[g.By]++
	}
	slices.SortFunc(st.Grants[passes:], func(a, b StatusGrant) int {
		return cmp.Or(turn[a.Request]-turn[b.Request], strings.Compare(a.Request, b.Request))
	})
	cut(&st.Grants, &over, passes)
	slices.SortFunc(st.Grants[min(passes, len(st.Grants)):], func(a, b StatusGrant) int { return strings.Compare(a.Request, b.Request) })
	cut(&st.Requests, &over, 0)
	cut(&st.Tokens, &over, 0)
	cut(&st.Invites, &over, 0)
	cut(&st.Grants, &over, 0)
	slices.SortFunc(st.Members, func(a, b StatusMember) int {
		return cmp.Or(revokedFirst(a.Revoked, b.Revoked), strings.Compare(a.Name, b.Name))
	})
	slices.SortFunc(st.People, func(a, b Person) int {
		return cmp.Or(revokedFirst(a.Removed, b.Removed), strings.Compare(a.Email, b.Email))
	})
	revoked, removed := 0, 0
	for _, m := range st.Members {
		if m.Revoked {
			revoked++
		}
	}
	for _, p := range st.People {
		if p.Removed {
			removed++
		}
	}
	cut(&st.Members, &over, revoked)
	cut(&st.People, &over, removed)
	cut(&st.Members, &over, 0)
	cut(&st.People, &over, 0)
	if len(st.Members) < revoked || len(st.People) < removed {
		st.RevokedAll = false
	}
	slices.SortFunc(st.Requests, func(a, b StatusGrantRequest) int { return a.At.Compare(b.At) })
	return nil
}

// keepLeft dates the leaving of the newest most people alone, and returns how
// many bytes of JSON the dates it drops had.
func (st *Status) keepLeft(most int) (freed int) {
	var gone []*Person
	for k := range st.People {
		if !st.People[k].LeftAt.IsZero() {
			gone = append(gone, &st.People[k])
		}
	}
	slices.SortFunc(gone, func(a, b *Person) int {
		return cmp.Or(b.LeftAt.Compare(a.LeftAt), strings.Compare(a.Email, b.Email))
	})
	for _, p := range gone[min(most, len(gone)):] {
		freed += len(`,"left_at":""`) + len(p.LeftAt.Format(time.RFC3339Nano))
		p.LeftAt = time.Time{}
	}
	return freed
}

// cut drops l's last elements, down to keep of them, while over is above 0,
// and takes the bytes of their JSON off it.
func cut[T any](l *[]T, over *int, keep int) {
	for *over > 0 && len(*l) > keep {
		b, err := json.Marshal((*l)[len(*l)-1])
		if err != nil { // the whole status was marshalled before
			return
		}
		*over -= len(b)
		if len(*l) > 1 {
			*over-- // its comma
		}
		*l = (*l)[:len(*l)-1]
	}
}

// revokedFirst orders the revoked before the rest, so a truncated status
// drops no revocation while they fit.
func revokedFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// tokenUsed reports whether token id can no longer enrol (i.mu held): a
// token is for a name not enrolled (Enrol), a rebind token until one of
// the name's certificates redeemed it.
func (i *Issuer) tokenUsed(id string, t *tokenRec) bool {
	n := i.names[t.name]
	return n != nil && (!t.rebind || slices.ContainsFunc(n.serials, func(sn string) bool { return i.certs[sn].token == id }))
}

// ErrStatus is a status a reader refuses.
var ErrStatus = errors.New("organisation status refused")

// VerifyStatus is a pinned reader's check (BIND:dash.statussig): s's body
// signed by the key of the issuer certificate it carries, that certificate
// signed by root (the organisation's, the reader's pin). It returns the
// status and that certificate, whose NotAfter is the days left a reader
// shows (BIND:dash.notafter).
func VerifyStatus(s SignedStatus, root *x509.Certificate) (Status, *x509.Certificate, error) {
	st, iss, err := CheckStatusSignature(s)
	if err != nil {
		return Status{}, nil, err
	}
	if err := iss.CheckSignatureFrom(root); err != nil {
		return Status{}, nil, fmt.Errorf("%w: its issuer certificate is not the organisation root's: %v", ErrStatus, err)
	}
	return st, iss, nil
}

// CheckStatusSignature checks only that s's body is signed by the issuer
// certificate inside it (a relay's sanity check, as for the CRL copy): it
// proves nothing about the organisation without VerifyStatus's root.
func CheckStatusSignature(s SignedStatus) (Status, *x509.Certificate, error) {
	var st Status
	if err := json.Unmarshal(s.Body, &st); err != nil {
		return Status{}, nil, fmt.Errorf("%w: %v", ErrStatus, err)
	}
	iss, err := orgid.StatusIssuer(s.Body, s.Sig)
	if err != nil {
		return Status{}, nil, fmt.Errorf("%w: %v", ErrStatus, err)
	}
	return st, iss, nil
}

// ErrTruncated: the log lacks the head of a status this issuer published,
// so lines at its tail are lost (a disk or a copy rolled back); acts they
// held (revocations, CRL Numbers) would be undone. A copy of a lost issuer
// comes back with nfltr org move send --restored (Restore), never by
// serving the shorter log.
var ErrTruncated = errors.New("the issuer's log ends before the head it published: lines at its tail are lost")

// CheckPublishedHead holds the log to msg, the relay's copy of the
// organisation's signed status (orgid.StatusCopy): when it is this
// organisation's, signed under its root, and names a head this log does
// not hold, the log lost lines at its tail (ErrTruncated; mutant truncation-unseen). A status from before a restore
// (the lost issuer's) is not held against the restored log, nor one that
// does not verify (the relay's word is no evidence).
func (i *Issuer) CheckPublishedHead(msg []byte) error {
	var s SignedStatus
	if json.Unmarshal(msg, &s) != nil {
		return nil
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	st, _, err := VerifyStatus(s, i.root)
	if err != nil || st.OrgID != i.orgID {
		return nil
	}
	if _, ok := i.heads[st.Head]; ok || (!i.restoredAt.IsZero() && st.At.Before(i.restoredAt)) {
		return nil
	}
	return fmt.Errorf("%w: the relay holds this issuer's status of %s at head %s, not in this log of %d lines (restore it with nfltr org move send --restored)", ErrTruncated, st.At.UTC().Format(time.RFC3339), st.Head, len(i.heads))
}
