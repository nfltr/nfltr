// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// A restore from a backup (spec/orgmove/OrgMove.tla Revive,
// spec/enrol/Enrol.tla Restore, spec/grant/Grant.tla Restore): a copy of
// the issuer directory of any age serves again only after it takes what
// the lost issuer last published: its newest CRL, the status signed with
// that CRL (its log head, every revoked name, removed person and revoked
// app) and the member log. What was revoked stays revoked, with no end
// (Enrol.tla NoRenewAfterRevoke, mutants drop-revoked-after-machinelife,
// restore-crl-only): the CRL alone does not say it, as it lists only
// unexpired certificates and a machine renews for RenewGrace after its
// last one ends. A revoked grant stays listed until it ends (Grant.tla
// RevokeBound). The restored line resumes the CRL Number at that CRL's
// (the next one is above every published one: CRLMonotone, mutant
// number-not-above-published) and voids every token made before it
// (TokenOnce, revive-keeps-tokens: the lost issuer may have redeemed it)
// and every join code the member log holds then (spec/codescope Restore,
// mutants restore-keeps-codes, void-in-memory: the lost issuer may have
// taken redeems and cancels the copy lacks).
// A machine that renewed after the copy holds a certificate the copy never
// saw; Renew adopts it (adoptable) so it renews on its own.

// RestoreQuiet: a restore takes only a published CRL signed this long ago:
// no issuer re-signed it for two of its rounds (CRLEvery), so the lost
// machine stopped publishing (OrgMove.tla Revive's Lost, the operator's
// signal). Earlier the signal was the CRL's lapse (an hour); with
// the CRL valid a day (CRLLife) the lapse would hold a restore for a day.
const RestoreQuiet = 2 * CRLEvery

// ErrNotQuiet: a restore over a CRL signed less than RestoreQuiet ago (an
// issuer may still publish).
var ErrNotQuiet = errors.New("the published CRL was signed less than 2 hours ago: an issuer may still publish (delete the old machine first; restore once no CRL was published for 2 hours)")

// ErrIncomplete: the carriers given do not hold all the lost issuer last
// published, so the restored issuer would forget a revocation.
var ErrIncomplete = errors.New("what the lost issuer last published is not all here")

// ErrKeysApart: two of the member logs given part at a change of the
// organisation's root or of a recovery key.
var ErrKeysApart = errors.New("two copies of the member log part where the root or a recovery key was replaced: somebody holds two of the organisation's keys. The copies do not say which one is yours: compare nfltr org status on your machines, and restore with a machine whose keys you made")

// Published is what one carrier (the relay, a member's organisation
// directory) holds of the lost issuer's publications; any may be missing.
type Published struct {
	CRL    []byte   // DER (a member's crl.der)
	Status []byte   // a SignedStatus, JSON (a member's status.json)
	Log    [][]byte // the member log's lines (a member's log.jsonl)
	// Newest is the number of the issuer's newest CRL as its mark on the
	// relay's copy names it (orgid.CRLMark), 0 without one: no older CRL is
	// restored from.
	Newest int64
}

// Taken is a restored line's part beyond its CRL: what the lost issuer's
// status shows that the copy lacks.
type Taken struct {
	Members []StatusMember `json:"members,omitempty"` // names revoked, or moved to other groups or another machine id, since the copy
	People  []string       `json:"people,omitempty"`  // removed since the copy
	Apps    []string       `json:"apps,omitempty"`    // revoked since the copy
	Renews  []string       `json:"renews,omitempty"`  // of Serials: listed for a move order, so their names still renew
}

// Restore commits the restored line from the newest CRL and status of
// relay, what the relay holds, and fleet, what members hold, and appends
// the member log entries the copy lacks. Each CRL must be signed by this
// issuer's key, and the newest RestoreQuiet old at now and not older than
// the copy's own. A relay that withholds the newest CRL from the restore
// is outvoted by a member's (OrgMove.tla OfferAny, IssuerNotBehindFleet,
// mutant restore-older-crl). ErrIncomplete, and nothing written, without
// the status signed with that CRL and, when the copy holds a member log,
// one that goes on from it. The root's access rules of that status are taken
// when they are newer than the copy's, so the next ones count on from the
// newest the fleet was shown (relay spec/rootheld/RulesFloor.tla Restore,
// mutant restore-keeps-old). Run before the fence (nfltr org move send
// --restored); after it commit refuses it. LastCRL then names the CRL
// taken. It returns the names, people and apps it marked revoked.
func (i *Issuer) Restore(relay Published, now time.Time, fleet ...Published) (revoked []string, err error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if err := i.refuseMoved(Entry{Act: ActRestored}); err != nil { // before the member log is written
		return nil, err
	}
	from := append([]Published{relay}, fleet...)
	var crl *x509.RevocationList
	for n, p := range from {
		if len(p.CRL) == 0 {
			continue
		}
		what := "the published CRL"
		if n > 0 {
			what = fmt.Sprintf("member CRL %d", n)
		}
		c, err := i.restorable(p.CRL, what)
		if err != nil {
			return nil, err
		}
		if crl == nil || c.Number.Cmp(crl.Number) > 0 {
			crl = c
		}
	}
	if crl == nil {
		return nil, fmt.Errorf("%w: no CRL", ErrIncomplete)
	}
	if crl.Number.Int64() < relay.Newest { // MARKED
		return nil, fmt.Errorf("%w: the relay names CRL #%d as the newest, the newest given is #%s", ErrIncomplete, relay.Newest, crl.Number)
	}
	if crl.Number.Int64() < i.crlNumber {
		return nil, fmt.Errorf("the newest CRL given, #%s, is older than the copy's own #%d: not the newest the fleet holds; not restored", crl.Number, i.crlNumber)
	}
	if now.Sub(crl.ThisUpdate) < RestoreQuiet {
		return nil, fmt.Errorf("%w: CRL #%s signed at %s, restorable from %s", ErrNotQuiet, crl.Number, crl.ThisUpdate.UTC().Format(time.RFC3339), crl.ThisUpdate.Add(RestoreQuiet).UTC().Format(time.RFC3339))
	}
	st, err := i.lastStatus(from, crl.Number.Int64())
	if err != nil {
		return nil, err
	}
	tail, err := i.logTail(from)
	if err != nil {
		return nil, err
	}
	sns := []string{}
	for _, e := range crl.RevokedCertificateEntries {
		sns = append(sns, hex.EncodeToString(e.SerialNumber.Bytes()))
	}
	rules, err := i.newerRules(st.Policy, now)
	if err != nil {
		return nil, err
	}
	taken, revoked := i.lacks(st, sns)
	before, err := i.takeTail(tail)
	if err != nil {
		return nil, err
	}
	var logN uint64
	if i.held() { // spec/codescope Restore: every code the log holds now is void, in the issuer's own log, before it serves
		_, logN = i.mlog.log.Head()
	}
	if err := i.commit(Entry{Time: now, Act: ActRestored, Number: crl.Number.Int64(), NotAfter: crl.NextUpdate, Serials: sns, Head: st.Head, LogN: logN, Taken: &taken}); err != nil {
		return nil, err
	}
	if rules != nil { // after the restored line: before it, a line of the copy is a second issuer's (OrgMove.tla AtMostOneIssuer)
		if err := i.commit(*rules); err != nil {
			return nil, err
		}
	}
	for _, sn := range slices.Sorted(slices.Values(i.grants.cut)) { // the copy never saw these revokes; the lost issuer recorded them
		grantLine(map[string]any{"ev": "revoke", "o": i.orgID, "sn": sn, "restored": true, "t": now.Unix()})
	}
	i.grants.cut = nil
	if before != nil { // a removal in the log no status showed yet
		if err := i.applyLogged(before, i.mlog.log.State(), movedKeys(tail), now); err != nil {
			return nil, err
		}
	}
	return revoked, nil
}

// newerRules is the line that takes the root's rules sp, nil when the status
// carried none or none newer than the copy's. Callers hold mu.
func (i *Issuer) newerRules(sp *orgid.SignedPolicy, now time.Time) (*Entry, error) {
	if sp == nil {
		return nil, nil
	}
	p, err := orgid.VerifyPolicy(*sp, i.root, i.orgID)
	if err != nil {
		return nil, fmt.Errorf("%w: the last status's access rules: %w", ErrIncomplete, err)
	}
	if p.Number <= i.policyNum {
		return nil, nil
	}
	return &Entry{Time: now, Act: ActPolicy, Number: p.Number, Policy: sp.Body, RootSig: sp.Sig}, nil
}

// lastStatus is the newest status the lost issuer signed among from,
// which must be signed with CRL number: an older one misses revocations, a
// newer one says a newer CRL was signed. Callers hold mu.
func (i *Issuer) lastStatus(from []Published, number int64) (Status, error) {
	var last *Status
	var why error
	for _, p := range from {
		if len(p.Status) == 0 {
			continue
		}
		var s SignedStatus
		if err := json.Unmarshal(p.Status, &s); err != nil {
			why = fmt.Errorf("%w: %v", ErrStatus, err)
			continue
		}
		st, iss, err := VerifyStatus(s, i.root)
		if err != nil { // a relay's forged one does not hide a member's
			why = err
			continue
		}
		if k, ok := issuerKey(iss); !ok || !k.Equal(i.key.Public()) || st.OrgID != i.orgID {
			why = fmt.Errorf("%w: not this issuer's", ErrStatus)
			continue
		}
		if last == nil || st.CRL.Number > last.CRL.Number || st.CRL.Number == last.CRL.Number && st.At.After(last.At) {
			last = &st
		}
	}
	switch {
	case last == nil && why != nil:
		return Status{}, fmt.Errorf("%w: no signed status of this issuer: %w", ErrIncomplete, why)
	case last == nil:
		return Status{}, fmt.Errorf("%w: no signed status of this issuer", ErrIncomplete)
	case last.CRL.Number < number:
		return Status{}, fmt.Errorf("%w: the newest status is of CRL #%d, the newest CRL is #%d", ErrIncomplete, last.CRL.Number, number)
	case last.CRL.Number > number:
		return Status{}, fmt.Errorf("%w: the issuer signed CRL #%d, the newest CRL given is #%d", ErrIncomplete, last.CRL.Number, number)
	case last.Truncated && !last.RevokedAll:
		return Status{}, fmt.Errorf("%w: the status of CRL #%d does not list every revoked name", ErrIncomplete, number)
	}
	for _, m := range last.Members {
		if m.Revoked && m.Serial == "" {
			return Status{}, fmt.Errorf("%w: the status names revoked %s without a serial", ErrStatus, m.Name)
		}
	}
	return *last, nil
}

// logTail is what the longest member log of from adds to the copy's (two
// that part at a change of a key: ErrKeysApart, never the longer one): none
// when the issuer sequences no member log and none is given. Callers hold
// mu.
func (i *Issuer) logTail(from []Published) ([][]byte, error) {
	if i.mlog == nil {
		return nil, nil
	}
	var own, longest [][]byte
	var taken [][][]byte
	if i.held() {
		own = i.mlog.log.Chain()
	}
	var why error
	for _, p := range from {
		if len(p.Log) == 0 {
			continue
		}
		l, _, err := pinMemberLog(i.root.PublicKey, p.Log)
		if err != nil {
			why = err
			continue
		}
		ch := l.Chain()
		if len(ch) < len(own) || !slices.EqualFunc(ch[:len(own)], own, bytes.Equal) {
			why = errors.New("a member log given does not go on from the copy's")
			continue
		}
		for _, other := range taken { // APART: which is the owner's is not to be told from the entries (RecoveryKeys.tla RestoreIssuer)
			if orglog.Apart(ch, other) {
				return nil, fmt.Errorf("%w: %w", ErrIncomplete, ErrKeysApart)
			}
		}
		taken = append(taken, ch)
		if len(ch) > len(longest) {
			longest = ch
		}
	}
	switch {
	case longest != nil:
		return longest[len(own):], nil
	case why != nil:
		return nil, fmt.Errorf("%w: no member log: %w", ErrIncomplete, why)
	case own != nil:
		return nil, fmt.Errorf("%w: no member log", ErrIncomplete)
	}
	return nil, nil
}

// takeTail appends tail to the member log (checked by logTail: every entry
// is valid on the chain, whenever it was signed) and returns the log's
// state before it, nil when nothing was appended or the log begins with
// it. Interrupted, the lines kept are the log's own: a restore run again
// takes the rest. Callers hold mu.
func (i *Issuer) takeTail(tail [][]byte) (*orglog.State, error) {
	if len(tail) == 0 {
		return nil, nil
	}
	lines := slices.Clone(i.mlog.lines)
	for _, line := range tail {
		if err := i.mlog.sink(line); err != nil {
			return nil, err
		}
		lines = append(lines, bytes.Clone(line))
	}
	l, org, err := pinMemberLog(i.root.PublicKey, lines)
	if err != nil {
		return nil, err
	}
	var before *orglog.State
	if i.held() {
		before = i.mlog.log.State()
	}
	i.mlog.log, i.mlog.org, i.mlog.lines = l, org, lines
	i.signers.add(true, lines...) // the tail's signers are no strangers
	return before, nil
}

// lacks is what st, the lost issuer's last status, shows that the copy
// does not hold, given sns, the serials its CRL lists; revoked names the
// machines, people and apps to mark revoked. Callers hold mu.
func (i *Issuer) lacks(st Status, sns []string) (t Taken, revoked []string) {
	for _, m := range st.Members {
		n := i.names[m.Name]
		switch {
		case m.Revoked && (n == nil || !n.revoked):
			t.Members = append(t.Members, m)
			revoked = append(revoked, m.Name)
		case !m.Revoked && n != nil && !n.revoked && (n.machineID != m.MachineID || !sameGroups(n.groups, m.Groups)):
			t.Members = append(t.Members, m)
		}
		if !m.Revoked && slices.Contains(sns, m.Serial) { // the newest of a name in good standing: a move order listed it (order.go)
			t.Renews = append(t.Renews, m.Serial)
		}
	}
	for _, p := range st.People {
		if p.Removed && !i.deniedDev(Device{Person: p.Email}) {
			t.People = append(t.People, p.Email)
			revoked = append(revoked, p.Email)
		}
	}
	for _, app := range st.RevokedApps {
		if !i.deniedDev(Device{App: app}) {
			t.Apps = append(t.Apps, app)
			revoked = append(revoked, app)
		}
	}
	return t, revoked
}

// restorable parses der, a CRL this issuer's key signed with a Number.
// Callers hold mu.
func (i *Issuer) restorable(der []byte, what string) (*x509.RevocationList, error) {
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if err := crl.CheckSignatureFrom(i.cert); err != nil {
		return nil, fmt.Errorf("%s is not this issuer's (rotated or renewed to another key since the copy: not restorable): %w", what, err)
	}
	if crl.Number == nil || !crl.Number.IsInt64() || crl.Number.Sign() < 0 {
		return nil, fmt.Errorf("%s has no Number", what)
	}
	return crl, nil
}

// applyRestored is apply's restored line.
func (i *Issuer) applyRestored(e Entry) {
	i.crlNumber = max(i.crlNumber, e.Number)
	i.crlNext, i.crlDue, i.restoredAt = e.NotAfter, true, e.Time
	for _, t := range i.tokens {
		t.void = true
	}
	i.codesVoidTo = max(i.codesVoidTo, e.LogN)
	if i.carried == nil {
		i.carried = map[string]bool{}
	}
	direct := map[string]*grantReq{}
	for id, r := range i.grants.reqs {
		direct[hex.EncodeToString(orgid.DirectSerial(i.orgID, id).Bytes())] = r
	}
	for _, sn := range e.Serials {
		if g := i.grants.issued[sn]; g != nil { // listed until it ends (grantSerials)
			i.grants.revokeSerial(sn)
		} else if r := direct[sn]; r != nil {
			r.revoke(e.Time)
		} else {
			i.carried[sn] = false
		}
	}
	if e.Taken == nil { // a restore of nfltr before the status was taken
		return
	}
	for _, sn := range e.Taken.Renews {
		i.carried[sn] = true
	}
	for _, m := range e.Taken.Members {
		n := i.names[m.Name]
		if n == nil { // joined and revoked since the copy: the name is never certified again
			n = &nameRec{dev: Device{Person: m.Person}, serials: []string{m.Serial}}
			i.names[m.Name] = n
			i.certs[m.Serial] = &certRec{name: m.Name, pub: m.Key, notAfter: m.NotAfter}
		}
		if n.machineID != m.MachineID { // Enrol.tla Rebind: the old machine id's certificates are retired
			n.retired, n.machineID = len(n.serials), m.MachineID
		}
		if !sameGroups(n.groups, m.Groups) {
			n.groups, n.ordered = m.Groups, true // which of the two wrote them, the status does not say
		}
		if m.Revoked { // Enrol.tla NoRenewAfterRevoke (mutant restore-crl-only)
			i.applyRevoked(m.Name, "", "", e.Time)
		}
	}
	for _, p := range e.Taken.People {
		i.applyRevoked("", p, "", e.Time)
	}
	for _, app := range e.Taken.Apps {
		i.applyRevoked("", "", app, e.Time)
	}
}

// carriedLife is the longest a serial on a CRL can still stand for: a
// machine's certificate, in a hosted organisation to its horizon, or a direct
// grant of a request made just before (directEnd).
const carriedLife = max(MachineLife+orghosted.HorizonLife, OrderLife+MaxGrantFor) + ClockSkew

// carriedSerials are the serials a restore took that listed lacks. The copy
// does not know whose they are, so not when the last certificate or grant
// under one ends: they are listed until none of them can stand at now, which
// is carriedLife after the restore.
func (i *Issuer) carriedSerials(listed map[string]bool, now time.Time) []string {
	if !now.Before(i.restoredAt.Add(carriedLife)) { // ENDED
		return nil
	}
	var out []string
	for sn := range i.carried {
		if !listed[sn] {
			out = append(out, sn)
		}
	}
	slices.Sort(out)
	return out
}

// adoptable: cur, a certificate not in the log, is one the lost issuer
// issued after the copy, which a restore accepts as the name's newest: the
// log holds a restore, cur predates it (every later certificate is in the
// log), this issuer's key signed it (no one else holds it), and it is of a
// name the log enrolled, not revoked, under the relay machine id the lost
// issuer's status names (a rebind after the copy: the new id's is adopted,
// the old id's certificates are retired).
// Callers hold mu.
func (i *Issuer) adoptable(cur *x509.Certificate) (*nameRec, bool) {
	if i.restoredAt.IsZero() || !cur.NotBefore.Before(i.restoredAt) || cur.CheckSignatureFrom(i.cert) != nil {
		return nil, false
	}
	n := i.names[cur.Subject.CommonName]
	if n == nil || n.revoked || i.deniedDev(n.dev) || orgid.MachineID(cur) != n.machineID {
		return nil, false
	}
	return n, true
}

// adopt commits the adopted line of cur (der) for name n. Callers hold mu.
func (i *Issuer) adopt(cur *x509.Certificate, der []byte, n *nameRec, now time.Time) error {
	sum := sha256.Sum256(der)
	return i.commit(Entry{Time: now, Act: ActAdopted, Name: cur.Subject.CommonName, Groups: slices.Clone(n.groups), MachineID: n.machineID,
		Person: n.dev.Person, App: n.dev.App, Serial: hex.EncodeToString(cur.SerialNumber.Bytes()),
		Key: orgid.KeyFingerprint(cur.PublicKey), Digest: hex.EncodeToString(sum[:]), NotAfter: cur.NotAfter})
}
