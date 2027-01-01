// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// One machine's revoke (relay
// spec/people/People.tla RevokeOne): nfltr machines revoke ends the relay
// credential, then here the organisation certificate of the same machine.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// RevokeMachine revokes, in the organisation's issuer, the organisation name
// of relay machine id: the name whose certificates carry id, or else a
// joined device's name (its certificates carry no relay machine id) equal
// to the relay machine's name. It writes the CRL that lists it; the
// issuer service publishes it and its status, and the relay applies the
// status. held is false when this machine is no member and holds no issuer; revoked is
// "" when no live name is the machine's.
func RevokeMachine(id, name string, now time.Time) (revoked string, held bool, err error) {
	return revokeMachine(defaultEnv(), id, name, now)
}

// revokeMachine is RevokeMachine in e. On a member machine its key signs
// the member log's removal and the issuer, wherever it runs, appends it
// over the relay and revokes the certificate (remoteRemove);
// only an issuer's machine that is no member revokes here.
func revokeMachine(e env, id, name string, now time.Time) (revoked string, held bool, err error) {
	if m, err := orgmachine.Open(filepath.Join(e.dir, "machine")); err == nil && m.HoldsLog() {
		ok, err := remoteRemove(e, m, name, now)
		if !ok {
			return "", true, err
		}
		return name, true, err
	}
	if !orgissuer.Exists(e.dir) {
		return "", false, nil
	}
	revoked, err = revokeHere(e, id, name, now)
	if err == nil && revoked != "" {
		redelegate(e, nil) // a hosted organisation: the relay's hosted signer gets the revoke
	}
	return revoked, true, err
}

// revokeHere is revokeMachine in the issuer's directory, under its lock.
func revokeHere(e env, id, name string, now time.Time) (revoked string, err error) {
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return "", err
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		return "", err
	}
	if revoked = iss.NameOfMachine(id); revoked == "" {
		if revoked, err = joinedName(s, name); err != nil || revoked == "" {
			return "", err
		}
	}
	if err := iss.Revoke(revoked, now); err != nil {
		return "", err
	}
	crl, err := iss.CRL(now)
	if err != nil {
		return revoked, err
	}
	if err := s.WriteCRL(crl, iss.Cert()); err != nil {
		return revoked, err
	}
	stillLogged(e, iss, revoked)
	return revoked, nil
}

// joinedName is name when the issuer's log holds it live with no relay
// machine id (a device a sign-in joined), "" otherwise.
func joinedName(s *orgissuer.Store, name string) (string, error) {
	lines, err := s.Lines()
	if err != nil {
		return "", err
	}
	entries, _, err := orgpki.VerifyLog(lines)
	if err != nil {
		return "", err
	}
	live := false
	for _, en := range entries {
		switch {
		case en.Act == orgpki.ActRevoked && slices.ContainsFunc(en.Filed, func(f orgpki.Filed) bool { return f.Name == name }):
			live = false // a removal of its person
		case en.Name != name:
		case en.Act == orgpki.ActIssued || en.Act == orgpki.ActRebound:
			live = en.MachineID == ""
		case en.Act == orgpki.ActRevoked:
			live = false
		}
	}
	if !live {
		return "", nil
	}
	return name, nil
}

// TwoNames is a machine the relay and the organisation call differently
// (joined under an nfltr-<n>, or under a number because the organisation
// gave its relay name before).
type TwoNames struct {
	Relay, Org string // its name at the relay, and in the organisation
	Person     string // its person, as the member log names them
	ID         string // its relay id
	// ByOrg: the name given is the organisation's (Org), and the relay calls
	// that machine Relay: a relay machine of the name given is another one.
	ByOrg bool
}

// OneOf is one of the machines a name fits: its relay id ("": none the relay
// lists), and its names at the relay and in the organisation ("": none).
type OneOf struct{ ID, Relay, Org string }

// SeveralMachines: Name fits more than one machine, so a revoke by it could
// end one nobody meant.
type SeveralMachines struct {
	Name string
	Each []OneOf
}

func (e SeveralMachines) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s fits %d machines; revoke the one you mean:", e.Name, len(e.Each))
	ids := map[string]int{}
	rename := ""
	for _, m := range e.Each {
		ids[m.ID]++
		if m.ID != "" && m.Relay == e.Name {
			rename = m.ID
		}
	}
	for _, m := range e.Each {
		var names []string
		if m.Relay != "" {
			names = append(names, m.Relay+" at the relay")
		}
		if m.Org != "" {
			names = append(names, m.Org+" in the organisation")
		}
		how := "nfltr machines revoke " + m.ID
		switch {
		case m.ID != "" && ids[m.ID] == 1:
		case m.Org != e.Name: // no id tells it apart, and its own name does
			how = "nfltr machines revoke " + m.Org
		case rename != "":
			how = fmt.Sprintf("give the other one another name first (nfltr machines rename %s NEW-NAME), then nfltr machines revoke %s", rename, m.Org)
		}
		fmt.Fprintf(&b, "\n  %s: %s: %s", cmp.Or(m.ID, "no id at the relay"), strings.Join(names, ", "), how)
	}
	return b.String()
}

// NamesOf is the machine the relay names arg (its name or id there) when
// the organisation calls it something else, or the one the organisation
// names arg when the relay does (ByOrg); ok is false when it has one name,
// or the relay links no machine arg to a person. Which relay machine
// is whose is the relay's word, so a revoke by the relay's name is
// confirmed with both names; the person is the member log's. A name that fits
// several machines is a SeveralMachines; a relay id is one machine's, whatever
// else is named so.
func NamesOf(arg string) (n TwoNames, ok bool, err error) { return namesOf(defaultEnv(), arg) }

func namesOf(e env, arg string) (n TwoNames, ok bool, err error) {
	m, err := orgmachine.Open(filepath.Join(e.dir, "machine"))
	if err != nil || !m.HoldsLog() || e.relay == nil {
		return n, false, nil // no member: it revokes at the relay alone, or here at the issuer by the relay's id
	}
	api, err := e.relay()
	if err != nil {
		return n, false, err
	}
	rows, err := personMachines(api, "")
	if se, no := errors.AsType[fleetapi.StatusError](err); no && (se.Status == http.StatusForbidden || se.Status == http.StatusNotFound) {
		return n, false, nil // the relay lists its machines' people to an admin's machine only
	}
	if err != nil {
		return n, false, err
	}
	byID := slices.ContainsFunc(rows, func(r personMachine) bool { return r.ID == arg })
	rows = slices.DeleteFunc(rows, func(r personMachine) bool {
		return byID && r.ID != arg || !byID && r.Name != arg && r.OrgName != arg
	})
	if len(rows) == 0 || !byID && !slices.ContainsFunc(rows, func(r personMachine) bool { return r.OrgName != r.Name }) {
		return n, false, nil
	}
	var l *orglog.Log
	if o, lerr := linkOf(e, m); lerr == nil {
		l = o.l
	} else if l, err = heldLog(m); err != nil {
		return n, false, lerr
	}
	live := map[string]string{} // name -> person
	for _, lm := range l.State().Machines {
		live[lm.Machine] = lm.Person
	}
	// One machine for each name of the organisation, which may have several
	// relay ids (it enrolled again).
	var each []OneOf
	for _, r := range rows {
		if !slices.ContainsFunc(each, func(o OneOf) bool { return o.Org != "" && o.Org == r.OrgName }) {
			each = append(each, OneOf{ID: r.ID, Relay: r.Name, Org: r.OrgName})
		}
	}
	if _, is := live[arg]; is && !byID && !slices.ContainsFunc(each, func(o OneOf) bool { return o.Org == arg || o.Org == "" }) {
		each = append(each, OneOf{Org: arg})
	}
	if len(each) > 1 {
		return n, false, SeveralMachines{Name: arg, Each: each}
	}
	one := each[0]
	person, in := live[one.Org]
	switch {
	case one.Org == "":
		return n, false, nil
	case one.Org == arg:
		if slices.ContainsFunc(rows, func(r personMachine) bool { return r.Name == arg }) {
			return n, false, nil
		}
		return TwoNames{ID: one.ID, Relay: one.Relay, Org: arg, Person: person, ByOrg: true}, in, nil
	case one.Org == one.Relay || !in && !wasMachine(l, one.Org): // removed in the organisation, the relay may not have ended it yet
		return n, false, nil
	}
	return TwoNames{ID: one.ID, Relay: one.Relay, Org: one.Org, Person: person}, true, nil
}

// NamesAnother is a SeveralMachines when this is an issuer's machine that is no
// member, name a machine of the organisation, and id, which the relay lists
// under that name, another one there or none.
func NamesAnother(id, name string) error { return namesAnother(defaultEnv(), id, name) }

func namesAnother(e env, id, name string) error {
	return atIssuer(e, func(s *orgissuer.Store, iss *orgpki.Issuer) error {
		org := iss.NameOfMachine(id)
		if org == name || !iss.Live(name) {
			return nil
		}
		has, err := loggedID(s, name)
		if err != nil || org == "" && has == "" { // a joined device: its certificates carry no id
			return err
		}
		return SeveralMachines{Name: name, Each: []OneOf{{ID: id, Relay: name, Org: org}, {ID: has, Org: name}}}
	})
}

// NameOfID is the organisation's name of the machine with relay id id, on an
// issuer's machine that is no member; "" for none, and elsewhere.
func NameOfID(id string) (name string, err error) {
	err = atIssuer(defaultEnv(), func(_ *orgissuer.Store, iss *orgpki.Issuer) error {
		name = iss.NameOfMachine(id)
		return nil
	})
	return name, err
}

// atIssuer calls f under the issuer's lock on an issuer's machine that is no
// member, and does nothing elsewhere: a member revokes by the name.
func atIssuer(e env, f func(*orgissuer.Store, *orgpki.Issuer) error) error {
	if m, err := orgmachine.Open(filepath.Join(e.dir, "machine")); err == nil && m.HoldsLog() || !orgissuer.Exists(e.dir) {
		return nil
	}
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return err
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		return err
	}
	return f(s, iss)
}

// loggedID is the relay machine id that name's certificates carry, by the
// issuer's log; "" for none.
func loggedID(s *orgissuer.Store, name string) (id string, err error) {
	lines, err := s.Lines()
	if err != nil {
		return "", err
	}
	entries, _, err := orgpki.VerifyLog(lines)
	for _, en := range entries {
		if en.Name == name && (en.Act == orgpki.ActIssued || en.Act == orgpki.ActRebound) {
			id = en.MachineID
		}
	}
	return id, err
}

// RevokeName revokes organisation name name on the issuer's machine when
// the relay has no machine of it (enrolled by token with no relay machine,
// or one the relay removed already): nfltr machines revoke's second
// half without its first. held is false away from the issuer.
func RevokeName(name string, now time.Time) (held bool, err error) {
	return revokeOrgName(defaultEnv(), name, now)
}

// revokeOrgName is RevokeName in e. Where the issuer moved away (this
// machine keeps its fenced copy) or never ran, a member machine has the
// issuer, wherever it runs, append the member log's removal (remoteRemove).
func revokeOrgName(e env, name string, now time.Time) (held bool, err error) {
	var moved error
	if orgissuer.Exists(e.dir) {
		err := revokeName(e, name, now)
		if err == nil {
			redelegate(e, nil) // a hosted organisation: the relay's hosted signer gets the revoke
		}
		if !errors.Is(err, orgpki.ErrMoved) {
			return true, err
		}
		moved = err
	}
	m, err := orgmachine.Open(filepath.Join(e.dir, "machine"))
	if err != nil || !m.HoldsLog() {
		return moved != nil, moved
	}
	ok, err := remoteRemove(e, m, name, now)
	return ok || err != nil, err
}

// HoldsIssuer refuses the revoke of the machine that holds the
// organisation's issuer.
type HoldsIssuer struct{ Name string }

func (e HoldsIssuer) Error() string {
	return fmt.Sprintf("%s holds your organisation's issuer: revoked, it could publish nothing, and no machine could be added, renewed or revoked again; move the issuer first (nfltr org move receive on the machine that takes over; if %s is lost, the same from its backup, sent with nfltr org move send --restored), then run nfltr machines revoke %s again; nothing was revoked", e.Name, e.Name, e.Name)
}

// CheckRevoke is HoldsIssuer when relay machine id, named name, holds the
// issuer of this machine's organisation, by the status that issuer signed
// last; nil when it does not, and on a machine in no organisation. Any
// other error: it could not tell.
func CheckRevoke(id, name string) error { return checkRevoke(defaultEnv(), id, name) }

func checkRevoke(e env, id, name string) error {
	if _, err := orgid.Load(filepath.Join(e.dir, "machine")); err != nil {
		return nil // no member: it can read no status
	}
	v, err := readSelf(e)
	if err != nil {
		return err
	}
	sr, ok := v.mb.(statusReader)
	if !ok {
		return errors.New("this relay client holds no organisation status")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	raw, err := sr.OrgStatus(ctx, v.pins.OrgID)
	if err != nil {
		return err
	}
	st, err := checkStatus(raw, v.pins)
	switch {
	case err != nil:
		return err
	case st.Host == orgpki.StatusHost{}:
		return errors.New("its issuer does not say which machine it is on: update nfltr there")
	case st.Host.MachineID != "" && st.Host.MachineID == id, st.Host.Name != "" && st.Host.Name == name:
		return HoldsIssuer{Name: name}
	}
	return nil
}

// PublishStatus puts this machine's issuer's signed status on the relay
// now, as its issuer service does on change: the relay applies it (the
// organisation's revoked names end their relay credential) before it
// answers, so once it returns nil the relay refuses a machine this issuer
// revoked (TestJourneyRevokeRefusesAtOnce; the service's put came after
// nfltr machines revoke returned, and nfltr status said online). held is
// false where this machine holds no issuer (nothing put).
func PublishStatus(now time.Time) (held bool, err error) {
	return publishStatus(defaultEnv(), now)
}

// statusPutWait bounds publishStatus's put, a cut put's resends included.
var statusPutWait = 10 * time.Second

func publishStatus(e env, now time.Time) (held bool, err error) {
	if !orgissuer.Exists(e.dir) {
		return false, nil
	}
	mb, err := e.mailbox()
	if err != nil {
		return true, err
	}
	w, ok := mb.(orgenrol.StatusCopyWriter)
	if !ok {
		return true, errors.New("this relay client keeps no organisation status")
	}
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return true, err
	}
	iss, err := s.Open()
	var st orgpki.SignedStatus
	if err == nil {
		st, err = iss.SignedStatus(now)
	}
	s.Unlock()
	if err != nil {
		return true, err
	}
	data, err := json.Marshal(st)
	if err != nil {
		return true, err
	}
	// A put a draining relay cuts (502, 503, 504) is put again, as the
	// issuer's own puts are; a put is idempotent.
	err = orgenrol.Resending(context.Background(), statusPutWait, func(ctx context.Context) error {
		return w.PutOrgStatus(ctx, iss.OrgID(), data)
	})
	// The relay's answer to a put from an account holding another
	// organisation's status (relay org_status.go errOtherOrg, 409).
	var me *mailboxclient.Error
	if errors.As(err, &me) && me.HTTPStatus == http.StatusConflict && strings.Contains(me.Message, "one organisation per account") {
		return true, OtherOrgOnRelay{Err: errors.New(me.Message)}
	}
	// The organisation bound to another relay account (relay org_status.go
	// errOtherAccount, 409): its status is kept only from that account.
	if errors.As(err, &me) && me.HTTPStatus == http.StatusConflict && strings.Contains(me.Message, "another account's") {
		return true, fmt.Errorf("%w: the relay keeps this organisation's status only from the relay account it is bound to, not this machine's; move the issuer to a machine in that account (nfltr org move receive there, then nfltr org move send here)", err)
	}
	return true, err
}

// AwaitRevoked waits, up to wait, until the organisation's status the
// relay holds (its issuer's, checked under the root this machine pins)
// lists name revoked: where the issuer runs on another machine its
// service puts that status, and the relay refuses name's certificate once
// it applied it, which it does before it answers that put. nil once it
// does; else why not, so nfltr machines revoke never says done while the
// relay may still accept the certificate.
func AwaitRevoked(name string, wait time.Duration) error {
	return awaitRevoked(defaultEnv(), name, wait)
}

func awaitRevoked(e env, name string, wait time.Duration) error {
	if err := otherOrgOnAccount(e); err != nil {
		return err
	}
	deadline := time.Now().Add(wait)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		v, err := readMember(ctx, e)
		cancel()
		if err == nil {
			if listsRevoked(v.st, name) {
				return nil
			}
			err = fmt.Errorf("the relay's status of the organisation, signed %s, does not list %s revoked yet", v.st.At.UTC().Format(time.RFC3339), name)
		}
		if !time.Now().Before(deadline) {
			return err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// otherOrgOnAccount is OtherOrgOnRelay when this machine's relay account
// is bound to another organisation than this machine's: the relay keeps
// that one's status for the account, never this one's, so no wait can
// see it list a revoke. nil when it is this one, none, or unknown.
func otherOrgOnAccount(e env) error {
	if e.relay == nil {
		return nil
	}
	v, err := readSelf(e)
	if err != nil {
		return nil
	}
	api, err := e.relay()
	if err != nil {
		return nil
	}
	bound, err := accountOrg(api)
	if err != nil || bound == "" || bound == v.pins.OrgID {
		return nil
	}
	return OtherOrgOnRelay{Err: fmt.Errorf("this relay account has organisation %s: one organisation per account", bound)}
}

// listsRevoked reports whether st lists name revoked: every entry of it
// revoked, or none in a status that lists every member.
func listsRevoked(st orgpki.Status, name string) bool {
	seen := false
	for _, m := range st.Members {
		if m.Name == name {
			if !m.Revoked {
				return false
			}
			seen = true
		}
	}
	return seen || !st.Truncated
}

// OtherOrgOnRelay is a status put the relay refused because this
// machine's relay account holds another organisation's status (relay
// org_status.go errOtherOrg; spec/people/PersonEnrol.tla: one
// organisation per account): the relay never keeps this organisation's
// status, so it refuses none of its names by it, and a put again cannot
// change that. Its members still refuse a revoked name by the CRL.
type OtherOrgOnRelay struct{ Err error }

func (e OtherOrgOnRelay) Error() string { return e.Err.Error() }
func (e OtherOrgOnRelay) Unwrap() error { return e.Err }
