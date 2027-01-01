// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// Direct grants: an approver-signed grant that needs no issuer
// (spec/proverif/approvedirect.pv, and the TLA+ model of the same design
// kept with the closed relay server: Open, DirectRevoke, Deliver). The approval (GrantAct, Act approve)
// names the requester's key (Key, an orglog.KeyID) and its window [NB,
// Until); the requester's own key signs the certificate that carries it
// (DirectCarrier), and the serving machine checks root -> approvers rule
// -> approver key -> grant -> requester (checkApproval), the rule's cap,
// then the revocations: a revoke of the request signed by the root or by
// the grant's own approver, taken directly (TakeGrantRevoke) or listed on
// the issuer's CRL (the list the hosted signer re-dates, DirectSerial),
// which must be fresh. An approval without Key is carried by the issuer's
// certificate as before (checkCarrier).

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgaudit"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// GrantRevokeAct is a revoke of request ID (relay org orgpki GrantRevoke).
const GrantRevokeAct = "revoke"

// rootRevoker marks a root-signed revoke in Verifier.grantRevs.
const rootRevoker = "root"

// DirectSerial is the serial of every direct grant of request id of
// organisation orgID: what the issuer's CRL lists when that request is
// revoked (the hosted list, the fallback of TakeGrantRevoke).
func DirectSerial(orgID, id string) *big.Int {
	sum := sha256.Sum256([]byte("nfltr-direct-grant-v1\x00" + orgID + "\x00" + id))
	return new(big.Int).SetBytes(sum[:16])
}

// PassSerial is what the issuer's CRL lists when the machine key by (its
// orglog.KeyID; "": an admin or the root) revoked step id of a pass. It names
// the key because whoever signs a step chooses its id: a serving machine
// counts the revoke only of a key that signed the step or one above it, so
// nobody ends, or keeps from its end, a step of the same name that another
// gave. It is never a request's (DirectSerial).
func PassSerial(orgID, id, by string) *big.Int {
	sum := sha256.Sum256([]byte("nfltr-pass-v1\x00" + orgID + "\x00" + id + "\x00" + by))
	return new(big.Int).SetBytes(sum[:16])
}

// DirectCarrier is the certificate the requester's key (leaf's, key)
// signs to carry direct grant sa (SignedAct JSON) in its sessions, after
// its own certificate and its issuer's (Identity.ClientCertificate).
func DirectCarrier(sa []byte, leaf *x509.Certificate, key crypto.Signer) (*x509.Certificate, error) {
	var s SignedAct
	var a GrantAct
	if json.Unmarshal(sa, &s) != nil || json.Unmarshal(s.Body, &a) != nil || a.Key == "" {
		return nil, errors.New("not a direct grant")
	}
	tmpl := &x509.Certificate{SerialNumber: DirectSerial(a.OrgID, a.ID), NotBefore: a.NB, NotAfter: a.Until,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        []*url.URL{GrantURI(a.OrgID, Grant{Request: a.ID, Who: a.Who, Where: a.Where, Service: a.Service, Approval: string(sa)})}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, leaf.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// TakeGrantRevoke takes a revoke of a grant's request (SignedAct JSON):
// signed by the root (no Cert), or by a machine key (Cert) or an approver
// key's passkey (Passkey, one the member log admits), which revokes only
// the grants that key signed (an approver's own revoke reaching the
// serving machine directly, whichever kind of key granted: ApproveDirect
// DirectBound, mutant passkey-revoke-ignored).
func (v *Verifier) TakeGrantRevoke(raw []byte) error {
	_, err := v.takeGrantRevoke(raw, true)
	return err
}

// takeGrantRevoke is TakeGrantRevoke; added: the revoke was not held.
// With take false it only checks the revoke: held, v is unchanged.
func (v *Verifier) takeGrantRevoke(raw []byte, take bool) (added bool, err error) {
	return v.grantRevoke(raw, take, false)
}

// grantRevoke is takeGrantRevoke; kept: a line of this machine's own
// RevokesFile, whose root signature was checked before it was written
// (TakeKeptRevokes).
func (v *Verifier) grantRevoke(raw []byte, take, kept bool) (added bool, err error) {
	var sa SignedAct
	var a GrantAct
	if json.Unmarshal(raw, &sa) != nil || json.Unmarshal(sa.Body, &a) != nil || a.Act != GrantRevokeAct || a.ID == "" {
		return false, errors.New("org: not a grant revoke")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if a.OrgID != v.orgID {
		return false, errors.New("org: a revoke of another organisation")
	}
	if revokeOver(a, time.Now()) {
		return false, errRevokeOver
	}
	msg := append([]byte(GrantActPrefix), sa.Body...)
	by := rootRevoker
	if sa.Passkey != nil {
		if v.log == nil {
			return false, fmt.Errorf("org: a passkey's revoke: %w", ErrNoMemberLog)
		}
		k, err := v.passkeySigner(sa)
		if err != nil {
			return false, fmt.Errorf("org: a revoke not signed by an approver key: %w", err)
		}
		by = k.Key
	} else if sa.Cert == nil {
		if !kept && !RootSigned(v.root, msg, sa.Sig) {
			return false, errors.New("org: a revoke not signed by the root")
		}
	} else {
		c, err := x509.ParseCertificate(sa.Cert)
		if err != nil || !RootSigned(c, msg, sa.Sig) {
			return false, errors.New("org: a revoke not signed by its certificate's key")
		}
		if by, err = orglog.KeyID(c.PublicKey); err != nil {
			return false, err
		}
	}
	if v.grantRevs[a.ID][by] {
		return false, nil
	}
	if !take {
		return true, nil
	}
	if v.grantRevs == nil {
		v.grantRevs = map[string]map[string]bool{}
	}
	if v.grantRevs[a.ID] == nil {
		v.grantRevs[a.ID] = map[string]bool{}
	}
	v.grantRevs[a.ID][by] = true
	if v.revLines == nil {
		v.revLines = map[string][]byte{}
	}
	v.revLines[a.ID+" "+by] = bytes.Clone(raw)
	v.revOrder = append(v.revOrder, a.ID+" "+by)
	return true, nil
}

// errRevokeOver: the pass a revoke names has ended by itself.
var errRevokeOver = errors.New("org: a revoke of a pass that has ended")

// revokeOver: revoke a says until when its pass runs (Identity.RevokePass),
// and that is over, on a clock that runs behind too: nobody keeps it any
// more (spec/passon/PassRevokes.tla counts-ended, forgets-early). It is its
// signer's word, and a signer who writes an earlier end takes only its own
// revoke back. A grant's revoke says none and is kept for good.
func revokeOver(a GrantAct, now time.Time) bool {
	return a.Act == GrantRevokeAct && !a.Until.IsZero() && !now.Before(a.Until.Add(revokeSkew))
}

const revokeSkew = 5 * time.Minute

// forgetOver drops the revokes v holds whose passes have ended. Callers hold
// mu.
func (v *Verifier) forgetOver(now time.Time) {
	v.revOrder = slices.DeleteFunc(v.revOrder, func(k string) bool {
		var sa SignedAct
		var a GrantAct
		if json.Unmarshal(v.revLines[k], &sa) != nil || json.Unmarshal(sa.Body, &a) != nil || !revokeOver(a, now) {
			return false
		}
		id, by, _ := strings.Cut(k, " ")
		delete(v.revLines, k)
		if delete(v.grantRevs[id], by); len(v.grantRevs[id]) == 0 {
			delete(v.grantRevs, id)
		}
		v.overLines++
		return true
	})
}

// DirectRevoked is when the organisation revoked the direct grants of
// request id, as a CRL v holds lists them (DirectSerial); ok is false
// while none does. A vendor's machine learns a customer's revoke there:
// the relay gives another account no approver's revoke mailbox.
func (v *Verifier) DirectRevoked(id string) (at time.Time, ok bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.directListed(id)
}

// directListed is DirectRevoked under mu: any list v holds, of whichever
// issuer under its root, names the request (ApproveDirect HeldCuts,
// mutant presented-issuer-only). Callers hold mu.
func (v *Verifier) directListed(id string) (at time.Time, ok bool) {
	return v.serialListed(DirectSerial(v.orgID, id))
}

// passListed: a list v holds names step id of a pass as revoked by key by
// ("": by an admin or the root). Callers hold mu.
func (v *Verifier) passListed(id, by string) bool {
	_, listed := v.serialListed(PassSerial(v.orgID, id, by))
	return listed
}

func (v *Verifier) serialListed(serial *big.Int) (at time.Time, ok bool) {
	sn := serial.String()
	for _, crl := range v.crls {
		if crl.revoked[sn] {
			return crl.at[sn], true
		}
	}
	return time.Time{}, false
}

// TakeRevokes takes revokes of direct grants (orggossip.RevokeTaker: a
// peer's, or this machine's own approver's, RevokeDirect) and keeps the
// new ones in RevokesFile; a held session is checked again. err: the
// file did not take them, and none was taken.
func (m *Identity) TakeRevokes(revokes [][]byte) (changed bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if changed, err = KeepRevokes(m.dir, m.ver, revokes); !changed {
		return false, err
	}
	m.signal()
	return true, nil
}

// KeepRevokes appends the new revokes of revokes (each checked as
// TakeGrantRevoke checks it, its signer and the bounds first)
// to dir's RevokesFile, which a restart reads
// again, and takes them into v only once the file holds them
// (CrossGrant.tla TakeD, RevokeKept); changed: one was new. A failed
// write takes none and is err. The caller holds its machine's lock and
// signals the change.
func KeepRevokes(dir string, v *Verifier, revokes [][]byte) (changed bool, err error) {
	var add []byte
	var lines [][]byte
	for _, r := range v.admitRevokes(revokes) { // the others are dropped (revokebound.go)
		var line bytes.Buffer
		if json.Compact(&line, r) != nil {
			continue
		}
		if ok, _ := v.takeGrantRevoke(line.Bytes(), false); ok {
			add = append(append(add, line.Bytes()...), '\n')
			lines = append(lines, line.Bytes())
		}
	}
	if add == nil {
		return false, nil
	}
	v.mu.Lock()
	write := v.writeRevokes
	v.mu.Unlock()
	if write == nil {
		write = appendRevokes
	}
	if err := write(dir, add); err != nil {
		return false, fmt.Errorf("org: %s did not keep the revokes, so none was taken: %w", RevokesFile, err)
	}
	for _, l := range lines {
		_, _ = v.takeGrantRevoke(l, true)
	}
	v.dropOver(dir)
	return true, nil
}

// dropOver drops the revokes of ended passes from dir's RevokesFile once they
// are many. The file holds every revoke that stands either way: one that
// cannot be made shorter only stays long.
func (v *Verifier) dropOver(dir string) {
	v.mu.Lock()
	over := v.overLines
	v.mu.Unlock()
	if over >= maxOverLines {
		if err := orgaudit.CompactLines(filepath.Join(dir, RevokesFile), func(l []byte) bool {
			var sa SignedAct
			var a GrantAct
			return json.Unmarshal(l, &sa) == nil && json.Unmarshal(sa.Body, &a) == nil && revokeOver(a, time.Now())
		}); err == nil {
			v.mu.Lock()
			v.overLines = 0
			v.mu.Unlock()
		}
	}
}

// maxOverLines: past so many revokes of ended passes in RevokesFile, the
// next revoke kept drops them from it.
const maxOverLines = 64

// appendRevokes appends lines to dir's RevokesFile durably
// (orgaudit.AppendLines): KeepRevokes' write.
func appendRevokes(dir string, lines []byte) error {
	return orgaudit.AppendLines(orgaudit.OS, filepath.Join(dir, RevokesFile), lines)
}

// follow has this machine read the revoke mailbox of the approver whose key
// is key ("" the root's, which has none) until until, the end of a grant it
// signed. Callers hold mu.
func (v *Verifier) follow(key string, until time.Time) {
	if key == "" || !until.After(v.approvers[key]) {
		return
	}
	if v.approvers == nil {
		v.approvers = map[string]time.Time{}
	}
	if _, held := v.approvers[key]; !held && v.newApprover != nil { // its mailbox is read at once (followRevokes)
		select {
		case v.newApprover <- struct{}{}:
		default:
		}
	}
	v.approvers[key] = until
}

// approverHeld is signalled when follow names a key it did not.
func (v *Verifier) approverHeld() <-chan struct{} {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.newApprover == nil {
		v.newApprover = make(chan struct{}, 1)
	}
	return v.newApprover
}

// checkDirect is checkApproval's tail for a direct grant a, signed by
// approver key key, presented by leaf (issued by issuer): the key, the
// window, the rule's cap and the revocations: a revoke taken directly, or
// one any held list names (directListed), while the list that speaks for
// the session (sessionCRL) is fresh; next bounds the session (that list's
// NextUpdate). Callers hold mu.
func (v *Verifier) checkDirect(g *x509.Certificate, gr Grant, a GrantAct, key string, issuer, leaf *x509.Certificate, now time.Time) (next time.Time, why string, err error) {
	v.follow(key, a.Until)
	lk, _ := orglog.KeyID(leaf.PublicKey)
	capOf := v.log.State().ApproverCaps[orglog.Place{Service: a.Service, Place: a.Where}]
	crl := v.sessionCRL(issuer)
	switch {
	case strings.HasPrefix(a.ID, PassIDPrefix): // a revoke of that name ends a pass (nfltr access revoke), and would leave this grant
		return time.Time{}, "id", errors.New("the grant has a pass's name")
	case a.Key != lk: // NoWiden: another requester
		return time.Time{}, "who", errors.New("the grant is another key's")
	case g.URIs[0].Host != Domain(v.orgID) || gr.Who != a.Who || gr.Where != a.Where || gr.Service != a.Service:
		return time.Time{}, "service", errors.New("the carrier does not restate its grant")
	case a.NB.IsZero() || now.Before(a.NB):
		return time.Time{}, "early", fmt.Errorf("the grant starts at %s", a.NB.UTC().Format(time.RFC3339))
	case a.Until.Sub(a.NB) > MaxGrantFor: // whatever window the requester and the approver signed
		return time.Time{}, "life", fmt.Errorf("the grant runs %s, the most is %s", a.Until.Sub(a.NB), MaxGrantFor)
	case capOf > 0 && a.Until.Sub(a.NB) > capOf: // the root's cap for the service
		return time.Time{}, "cap", fmt.Errorf("the grant runs %s, past the root's cap of %s for %s/%s", a.Until.Sub(a.NB), capOf, a.Where, a.Service)
	case v.grantRevs[a.ID][rootRevoker] || v.grantRevs[a.ID][key]: // RevokeBound: the root's or its approver's revoke, sent directly
		return time.Time{}, "revoked", fmt.Errorf("grant %s was revoked", a.ID)
	case crl == nil:
		return time.Time{}, "nocrl", errors.New("no revocation list of the session's issuer: fail closed")
	case !now.Before(crl.next):
		return time.Time{}, "lapsed", errors.New("the revocation list lapsed: fail closed for grants")
	}
	if _, listed := v.directListed(a.ID); listed { // the hosted list, whichever issuer's
		return time.Time{}, "revoked", fmt.Errorf("grant %s was revoked", a.ID)
	}
	return crl.next, "", nil
}

// TakeDirectGrant keeps direct grant sa (SignedAct JSON, as its approver
// signed it) in GrantsFile when it names this machine's key: its sessions
// to the grant's service present it (ClientCertificate). The serving
// machine checks everything else. It returns once the file holds the
// grant durably. A grant the file holds already is not written again:
// a machine reads its grants from their drop box at every attempt, and
// the file holds each one once however often it is read.
func (m *Identity) TakeDirectGrant(sa []byte) error {
	var s SignedAct
	var a GrantAct
	if json.Unmarshal(sa, &s) != nil || json.Unmarshal(s.Body, &a) != nil || a.Act != GrantApproveAct || a.Key == "" {
		return errors.New("org: not a direct grant")
	}
	cert, err := m.Certificate()
	if err != nil || cert == nil || cert.Leaf == nil {
		return errors.New("org: this machine holds no certificate")
	}
	if k, _ := orglog.KeyID(cert.Leaf.PublicKey); k != a.Key {
		return errors.New("org: the grant is another key's")
	}
	var line bytes.Buffer
	if err := json.Compact(&line, sa); err != nil {
		return err
	}
	line.WriteByte('\n')
	path := filepath.Join(m.dir, GrantsFile)
	if held, err := os.ReadFile(path); err == nil && holdsLine(held, line.Bytes()) { // #nosec G304 -- a file of the machine's own directory
		return nil // read again from its box: kept once
	}
	return orgaudit.AppendLines(orgaudit.OS, path, line.Bytes())
}

// holdsLine reports whether file holds line (ending in '\n') as a whole
// line. A last line a crash cut short has no end and is not held.
func holdsLine(file, line []byte) bool {
	return bytes.HasPrefix(file, line) || bytes.Contains(file, append([]byte{'\n'}, line...))
}

// directGrantFor is the carrier of the direct grant of organisation org
// in GrantsFile for this machine's key (cert) and service, in force at
// now and not on the CRL ver, org's verifier, holds, the newest
// (newerGrant): for the place where when there is one, else for any
// place.
func (m *Identity) directGrantFor(cert *tls.Certificate, ver *Verifier, org, service, where string, now time.Time) *x509.Certificate {
	b, err := os.ReadFile(filepath.Join(m.dir, GrantsFile)) // #nosec G304 -- a file of the machine's own directory
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if err != nil || !ok {
		return nil
	}
	own, _ := orglog.KeyID(cert.Leaf.PublicKey)
	var best []byte
	var bestA GrantAct
	for _, l := range strings.Split(string(b), "\n") {
		var s SignedAct
		var a GrantAct
		if json.Unmarshal([]byte(l), &s) != nil || json.Unmarshal(s.Body, &a) != nil {
			continue
		}
		if a.Key != own || a.OrgID != org || a.Service != service || now.Before(a.NB) || !now.Before(a.Until) || directRevoked(ver, a.ID) {
			continue
		}
		exact, bestExact := a.Where == where, best != nil && bestA.Where == where
		if best == nil || exact && !bestExact || exact == bestExact && newerGrant(a.signedAt(), a.Until, bestA.signedAt(), bestA.Until) {
			best, bestA = []byte(l), a
		}
	}
	if best == nil {
		return nil
	}
	c, err := DirectCarrier(best, cert.Leaf, signer)
	if err != nil {
		return nil
	}
	return c
}

// directRevoked reports whether the CRL ver holds (nil: none) lists the
// direct grants of request id.
func directRevoked(ver *Verifier, id string) bool {
	if ver == nil {
		return false
	}
	_, ok := ver.DirectRevoked(id)
	return ok
}

// signedAt is when approval a was signed: At, or the start of a member's
// direct grant, which carries no At; zero when it has neither.
func (a GrantAct) signedAt() time.Time {
	if a.At.IsZero() {
		return a.NB
	}
	return a.At
}

// carriedAt is signedAt of the approval grant certificate c carries, or
// the carrier's own start.
func carriedAt(c *x509.Certificate) time.Time {
	var s SignedAct
	var a GrantAct
	if g, ok := GrantOf(c); ok && json.Unmarshal([]byte(g.Approval), &s) == nil && json.Unmarshal(s.Body, &a) == nil && !a.signedAt().IsZero() {
		return a.signedAt()
	}
	return c.NotBefore
}

// newerGrant reports whether a session presents the grant signed at at,
// ending until, before the one signed at at2, ending until2: the later
// signed, whatever their ends, since a grant given after a revoke must
// work while the holder has not learned of the revoke (the issuer's CRL
// may list it late), and the revoked one may end later. Signed at once,
// the later ending.
func newerGrant(at, until, at2, until2 time.Time) bool {
	if !at.Equal(at2) {
		return at.After(at2)
	}
	return until.After(until2)
}

// newerCarrier is which of grant certificates a and b (either may be nil)
// a session to where presents: one for where itself before one for
// another place (a group), then as newerGrant orders them.
func newerCarrier(where string, a, b *x509.Certificate) *x509.Certificate {
	if a == nil || b == nil {
		return cmp.Or(a, b)
	}
	ga, _ := GrantOf(a)
	gb, _ := GrantOf(b)
	if ea, eb := ga.Where == where, gb.Where == where; ea != eb && eb || ea == eb && newerGrant(carriedAt(b), b.NotAfter, carriedAt(a), a.NotAfter) {
		return b
	}
	return a
}

// CheckApprover is what a serving machine holding v's log would say of
// an approval by the machine of cert of who's request for where/service:
// nil when cert's key is the approval key (ApproverOf) of a person the
// root's approvers rule names for it (or an admin key), not who itself
// (an approver's machine checks before it signs a direct grant).
func (v *Verifier) CheckApprover(cert *x509.Certificate, where, service, who string) error {
	return v.checkApprover(cert, where, service, who, true)
}

// CheckCrossApprover is CheckApprover for another organisation's
// request: a serving machine admits a cross-organisation approval only
// by a person the root's approvers rule names for where/service
// (CheckCrossGrant), never by an admin key alone.
func (v *Verifier) CheckCrossApprover(cert *x509.Certificate, where, service, who string) error {
	return v.checkApprover(cert, where, service, who, false)
}

// NotApprovalKeyError is CheckApprover's and CheckCrossApprover's refusal
// of a machine the member log files under Person that is not Person's
// approval key (ApproverOf); Owner: Person is the organisation's owner.
// Its text names where to approve instead.
type NotApprovalKeyError struct {
	Machine, Person string
	Owner           bool
}

func (e *NotApprovalKeyError) Error() string {
	if e.Owner {
		return fmt.Sprintf("machine %s was enrolled by the owner and approves nothing: approve on the owner's own machine (the one that ran nfltr org init)", e.Machine)
	}
	return fmt.Sprintf("machine %s is %s's but not their approval key, so it approves nothing: approve on the machine %s joined the organisation with, or have the root enrol a passkey for them (on the root's machine: nfltr access approvers --enrol %s --origin URL)", e.Machine, e.Person, e.Person, e.Person)
}

// NotApproverError is CheckApprover's and CheckCrossApprover's refusal
// of a person the root's approvers rule does not name for where/service.
type NotApproverError struct{ Person, Where, Service string }

func (e *NotApproverError) Error() string {
	return fmt.Sprintf("%s is not an approver the root named for %s/%s", e.Person, e.Where, e.Service)
}

func (v *Verifier) checkApprover(cert *x509.Certificate, where, service, who string, admin bool) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.log == nil {
		return ErrNoMemberLog
	}
	key, err := orglog.KeyID(cert.PublicKey)
	if err != nil {
		return err
	}
	st := v.log.State()
	m, ok := st.Admits(key)
	person, bound := ApproverOf(st, v.orgID, key)
	switch {
	case !ok || m.Person == "":
		return errors.New("this machine's key is not one the member log binds to a person")
	case !bound:
		return &NotApprovalKeyError{Machine: m.Machine, Person: m.Person, Owner: m.Person == ownerPerson(v.orgID)}
	case !slices.Contains(st.ApproversOf(service, where), person) && !(admin && ApprovesAny(st, key)):
		return &NotApproverError{Person: person, Where: where, Service: service}
	case who == KindPerson+":"+person:
		return errors.New("an approver never approves their own request")
	}
	return nil
}

// RevokeMailbox is the relay mailbox where the machine of approver key
// key (orglog.KeyID) of organisation orgID publishes the revokes it
// signed (a RevokeMessage, under one replace key): a broadcast that
// machine holds, which every serving machine holding a direct grant that
// key signed reads (Follow, HeldApprovers). It carries nothing secret and the
// relay can forge none of it: a serving machine takes only a revoke the
// grant's own approver (or the root) signed (TakeGrantRevoke), and
// withheld, the revoke still comes by the issuer's CRL and machine to
// machine (spec/crossgrant/CrossGrant.tla DeliverM).
func RevokeMailbox(orgID, key string) string { return "org." + orgID + ".revoke." + key }

// RevokeMessage is RevokeMailbox's message: every revoke its machine's
// key signed, each a SignedAct as signed.
type RevokeMessage struct {
	Revokes []json.RawMessage `json:"revokes"`
}

// RevokesBy are the revokes this machine holds that key signed
// (RevokeMailbox's message).
func (m *Identity) RevokesBy(key string) RevokeMessage {
	v := m.Verifier()
	v.mu.Lock()
	defer v.mu.Unlock()
	v.forgetOver(time.Now()) // PassRevokes.tla publishes-ended
	var out RevokeMessage
	for _, k := range slices.Sorted(maps.Keys(v.revLines)) {
		if strings.HasSuffix(k, " "+key) {
			out.Revokes = append(out.Revokes, bytes.Clone(v.revLines[k]))
		}
	}
	return out
}

// HeldApprovers are the approver keys whose direct grants this machine
// checked and that end after now: the revoke mailboxes it follows.
func (v *Verifier) HeldApprovers(now time.Time) []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []string
	for k, until := range v.approvers {
		if now.Before(until) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// followRevokes follows the revoke mailbox of each approver key whose
// direct grant m checked (HeldApprovers), from the first session that
// brought one until ctx ends, taking every revoke there (TakeRevokes:
// each checked against its signer, kept in RevokesFile, the held sessions
// checked again): an approver's nfltr access revoke ends the grant's
// sessions here at the mailbox's push, or at the next fresh read (every),
// with the issuer off (CrossGrant.tla DeliverM, MailRevokeBound).
func followRevokes(ctx context.Context, mb Mailbox, m *Identity, every time.Duration, now func() time.Time, logger *slog.Logger) {
	if c, ok := mb.(mailboxmsg.MemberReader); ok { // a member's read: it holds nothing (a vacant broadcast its approver's machine takes)
		mb = c.AsMember()
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	followed := map[string]bool{}
	t := time.NewTicker(min(every, 10*time.Second))
	defer t.Stop()
	held := m.Verifier().approverHeld()
	for {
		changed := m.Changed()
		for _, key := range m.Verifier().HeldApprovers(now()) {
			if followed[key] {
				continue
			}
			followed[key] = true
			wg.Go(func() {
				follow(ctx, mb, RevokeMailbox(m.OrgID(), key), every, func(p []byte) error {
					var rm RevokeMessage
					if err := json.Unmarshal(p, &rm); err != nil {
						return err
					}
					revokes := make([][]byte, len(rm.Revokes))
					for i, r := range rm.Revokes {
						revokes[i] = r
					}
					_, err := m.TakeRevokes(revokes)
					return err
				}, nil, logger)
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-held: // a revoke right after the first session is not left to the ticker
		case <-t.C:
		}
	}
}
