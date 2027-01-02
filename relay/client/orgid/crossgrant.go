// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// Cross-organisation grants (spec/crossgrant/CrossGrant.tla
// Open, spec/proverif/crossgrant.pv Admit, BIND:xg.*). A vendor's engineer
// stays in the vendor's organisation; the customer's root, or an approver the
// customer's log names for the service, signs an approval (GrantAct) that also
// names the vendor's organisation (VOrg: the genesis id of the vendor's member
// log, which pins the vendor's root), the vendor's person or group, a start,
// an end at most MaxCrossGrantLife after its signing, and that every session
// is recorded (RecSessions). The customer's issuer carries it in a grant
// certificate for the engineer's key, as for a member (grant.go): its CRL
// denies the serial. The serving machine checks the engineer's own chain with
// the vendor's verifier (TakeVendor): the vendor's log admits exactly the
// session's key, the vendor's CRL and checkpoint are fresh. The engineer is
// never a member of the customer's organisation: no rule applies to it.
//
// A direct cross-organisation grant (an approval naming the engineer's
// key, Key, as inside one organisation: direct.go) needs no issuer: the
// engineer's own key carries it (DirectCarrier), and the serving machine
// checks it as checkDirect does a member's (the key, the root's cap for
// the service, the root's or its approver's revoke, the customer's CRL as
// the fallback), with everything above (CrossGrant.tla Open, DeliverD).

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/orggossip"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// MaxCrossGrantLife bounds a cross-organisation grant's end after its
// signing: the member log checkpoint's life (orglog.MaxCheckpointLife), so
// a revocation the customer's issuer withholds ends with the grant
// (CrossGrant.tla CRevokeBound, mutant no-life-cap). Longer access is a
// new grant.
const MaxCrossGrantLife = 7 * 24 * time.Hour

// RecSessions is a cross-organisation approval's Rec: every session is
// recorded on the serving machine (client/agent refuses one whose record
// it cannot write).
const RecSessions = "sessions"

// logRecord is the rotation's record of the log v holds (orglog Record).
func (v *Verifier) logRecord() (orglog.Record, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.log == nil {
		return orglog.Record{}, false
	}
	return v.log.Record()
}

// RootBehind reports whether the member log v holds names, by its newest
// rotate entry, another root than the one v trusts: the organisation
// rotated its root and this machine has not taken the rotation.
func (v *Verifier) RootBehind() bool {
	at := v.Keys()
	k, err := orglog.KeyID(v.Root().PublicKey)
	return err == nil && at.RootChange.N > 0 && k != at.Root
}

// logOrg is the genesis id of the log v holds, "" with none.
func (v *Verifier) logOrg() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.log == nil {
		return ""
	}
	return v.log.Org()
}

// CheckCrossGrant admits leaf (issued by vissuer, a vendor's issuer) to
// one of services on this machine (self) by g, the grant certificate
// issuer (the customer's) signed carrying the approval: CrossGrant.tla
// Open. until is the earliest of the grant's end, the customer's CRL's
// NextUpdate and the vendor's check's Until (its CRL, checkpoint and
// chain): the session's timer.
func (v *Verifier) CheckCrossGrant(g, issuer, leaf, vissuer *x509.Certificate, self Checked, services []string, now time.Time) (Grant, time.Time, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	f := xgFacts{"ev": "open", "o": v.orgID, "svcs": append([]string{}, services...), "t": now.Unix(), "ok": false}
	gr, until, why, err := v.checkCross(g, issuer, leaf, vissuer, self, services, now, f)
	f["req"], f["why"], f["u"], f["ok"] = gr.Request, why, unix(until), err == nil
	xgTrace(f)
	return gr, until, err
}

// xgFacts is what one CheckCrossGrant saw, for its trace line
// (spec/crossgrant/TraceCrossGrant.tla).
type xgFacts map[string]any

func (v *Verifier) checkCross(g, issuer, leaf, vissuer *x509.Certificate, self Checked, services []string, now time.Time, f xgFacts) (Grant, time.Time, string, error) {
	gr, ok := GrantOf(g)
	if !ok {
		return gr, time.Time{}, "format", errors.New("not a grant certificate")
	}
	if v.log == nil {
		return gr, time.Time{}, "log", errors.New("this machine holds no member log of its organisation: no grant admitted")
	}
	var sa SignedAct
	var a GrantAct
	if gr.Approval == "" || json.Unmarshal([]byte(gr.Approval), &sa) != nil || json.Unmarshal(sa.Body, &a) != nil ||
		a.Act != GrantApproveAct || a.OrgID != v.orgID || a.ID != gr.Request || a.VOrg == "" {
		return gr, time.Time{}, "approval", errors.New("the grant carries no cross-organisation approval of this organisation")
	}
	gr.VOrg = a.VOrg
	f["vorg"], f["who"], f["svc"], f["at"], f["nb"], f["until"] = a.VOrg, a.Who, a.Service, unix(a.At), unix(a.NB), unix(a.Until)
	f["ap"] = append([]string{}, v.log.State().ApproversOf(a.Service, a.Where)...)
	by, key, signer, err := v.crossSigner(sa, a, issuer, now) // BIND:xg.signer, BIND:xg.notissuer
	f["by"] = by
	if err != nil {
		return gr, time.Time{}, "signer", err
	}
	vd := v.heldVendor(a.VOrg)
	if vd == nil || vd.logOrg() != a.VOrg { // BIND:xg.vorg
		v.want(a.VOrg, a.Until)
		return gr, time.Time{}, "vorg", fmt.Errorf("%w: this machine holds no member log of organisation %s, the grant's", orggossip.ErrVendorUnheld, a.VOrg)
	}
	id, err := vd.Check(leaf, vissuer, Peer{}, now) // BIND:xg.vmember: the vendor's log admits this key; its CRL, checkpoint
	if err != nil {
		v.want(a.VOrg, a.Until)
		return gr, time.Time{}, "vendor", fmt.Errorf("%w: the vendor's organisation does not admit %s: %v", orggossip.ErrVendorUnheld, leaf.Subject.CommonName, err)
	}
	f["korg"], f["person"], f["groups"] = vd.logOrg(), id.Person, append([]string{}, id.Groups...)
	f["vnext"], f["vrev"], f["vcp"] = vd.heldFor(leaf, vissuer)
	switch {
	case !bytes.Equal(g.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo):
		return gr, time.Time{}, "who", errors.New("the grant is another key's")
	case a.Who != KindPerson+":"+id.Person && !(len(a.Who) > len(KindGroup)+1 && a.Who[:len(KindGroup)+1] == KindGroup+":" && slices.Contains(id.Groups, a.Who[len(KindGroup)+1:])): // BIND:xg.who
		return gr, time.Time{}, "who", fmt.Errorf("the grant is %s's, not %s's (groups %v) of the vendor's organisation", a.Who, id.Person, id.Groups)
	case !slices.Contains(services, a.Service) || !matches(a.Where, self): // BIND:xg.svc
		return gr, time.Time{}, "service", fmt.Errorf("the grant is for %s/%s, not %s", a.Where, a.Service, self.Name)
	case a.At.IsZero() || a.NB.Before(a.At) || a.Until.Sub(a.At) > MaxCrossGrantLife: // BIND:xg.window
		return gr, time.Time{}, "life", fmt.Errorf("the grant's window %s to %s, signed %s, is not within %s of its signing", a.NB.UTC().Format(time.RFC3339), a.Until.UTC().Format(time.RFC3339), a.At.UTC().Format(time.RFC3339), MaxCrossGrantLife)
	case now.Before(a.NB):
		return gr, time.Time{}, "early", fmt.Errorf("the grant starts at %s", a.NB.UTC().Format(time.RFC3339))
	case !now.Before(a.Until) || !now.Before(g.NotAfter):
		return gr, time.Time{}, "expired", fmt.Errorf("the grant ended at %s", minTime(a.Until, g.NotAfter).UTC().Format(time.RFC3339))
	case a.Rec != RecSessions: // BIND:xg.rec
		return gr, time.Time{}, "rec", errors.New("the grant does not require every session recorded")
	}
	if who, err := requestOf(sa, a, leaf); err != nil {
		return gr, time.Time{}, "request", err
	} else if who == "" && a.Who != KindPerson+":"+id.Person || who != "" && who != a.Who {
		return gr, time.Time{}, "who", fmt.Errorf("the approval names %s, not the Who its request asked for", a.Who)
	}
	var next time.Time
	var why string
	if a.Key != "" { // a direct grant: no issuer in the path (direct.go)
		next, why, err = v.checkDirect(g, gr, a, key, issuer, leaf, now)
	} else {
		next, why, err = v.checkCarrier(g, gr, a, key, issuer, now)
	}
	f["cnext"], f["crev"], f["direct"] = unix(next), why == "revoked", a.Key != ""
	if a.Key != "" { // what the direct check saw, for the trace (TraceCrossGrant.tla)
		lk, _ := orglog.KeyID(leaf.PublicKey)
		capOf := v.log.State().ApproverCaps[orglog.Place{Service: a.Service, Place: a.Where}]
		f["dkey"], f["dcap"] = a.Key == lk, capOf <= 0 || a.Until.Sub(a.NB) <= capOf
		f["drev"] = v.grantRevs[a.ID][rootRevoker] || key != "" && v.grantRevs[a.ID][key]
	}
	if err != nil {
		return gr, time.Time{}, why, err
	}
	gr.By = by
	gr.VID, _ = OrgIDOfRoot(vd.Root())
	gr.Until = minTime(a.Until, g.NotAfter)
	return gr, untilSigner(minTime(gr.Until, minTime(next, id.Until)), signer), "", nil
}

// want marks vorg as named by a grant this machine's root or approver
// signed, until until. Callers hold mu.
func (v *Verifier) want(vorg string, until time.Time) {
	if v.wanted == nil {
		v.wanted = map[string]time.Time{}
	}
	if until.After(v.wanted[vorg]) {
		v.wanted[vorg] = until
	}
}

// UsePartners makes v keep the roots of the vendor organisations it holds
// in p (a machine's PartnersFile): a rotation taken is remembered across
// a restart. Before any vendor is taken.
func (v *Verifier) UsePartners(p *Partners) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.partners = p
}

// Partners is what v keeps of other organisations' roots (UsePartners; in
// memory only without one).
func (v *Verifier) Partners() *Partners {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.partners == nil {
		v.partners = MemoryPartners()
	}
	return v.partners
}

// TakeVendor is KeepVendor for a caller that holds no session to check
// again.
func (v *Verifier) TakeVendor(org string, peer orggossip.Gossip, p orggossip.VendorProof, now time.Time) error {
	_, err := v.KeepVendor(org, peer, p, now)
	return err
}

// KeepVendor takes organisation org's root, recovery, log, checkpoint and
// CRLs from a client's head exchange (orggossip.ServeVendor; peer, the
// client's Gossip, carries the checkpoint and CRL of issuers) into its
// vendor verifier: only for an org a grant this machine's root or an
// approver signed names (CheckCrossGrant), not yet ended at now, and
// only under the root the rotation's record among the proof's entries
// names (orglog.RecordOf: the genesis whose id is org and its newest
// rotate entry), which this machine keeps (Partners.Take) before it uses
// it: a proof from before a rotation it took is refused, also after a
// restart (PartnerRoot.tla Deliver, NoRollback). Newer statements are
// taken, older ones ignored. news: what v holds of the vendor is another
// than before (its root, log, checkpoint or lists), so every session is
// checked again: one admitted under the old root (OneRoot), or of a machine
// the vendor removed or revoked, ends then.
func (v *Verifier) KeepVendor(org string, peer orggossip.Gossip, p orggossip.VendorProof, now time.Time) (news bool, err error) {
	was := v.vendorHeld(org)
	moved, err := v.keepVendor(org, peer, p, now)
	return moved || v.vendorHeld(org) != was, err
}

// vendorHeld names what v holds of vendor org: its root, log head,
// checkpoint and lists; "" for none.
func (v *Verifier) vendorHeld(org string) string {
	v.mu.Lock()
	vd := v.vendors[org]
	v.mu.Unlock()
	if vd == nil {
		return ""
	}
	vd.mu.Lock()
	defer vd.mu.Unlock()
	s := []string{Fingerprint(vd.root)}
	if vd.log != nil {
		head, _ := vd.log.Head()
		s = append(s, head)
	}
	if vd.cp != nil {
		s = append(s, vd.cp.Time().String())
	}
	if vd.issuers != nil {
		s = append(s, "issuers "+vd.issuers.number.String())
	}
	for _, fp := range slices.Sorted(maps.Keys(vd.crls)) {
		s = append(s, fp+" "+vd.crls[fp].number.String())
	}
	return strings.Join(s, "\n")
}

func (v *Verifier) keepVendor(org string, peer orggossip.Gossip, p orggossip.VendorProof, now time.Time) (moved bool, err error) {
	v.mu.Lock()
	until := v.wanted[org]
	v.mu.Unlock()
	if !now.Before(until) {
		return false, fmt.Errorf("org: no grant this machine holds names organisation %s", org)
	}
	root, err := x509.ParseCertificate(p.Root)
	if err != nil {
		return false, fmt.Errorf("org: organisation %s's root: %w", org, err)
	}
	rec, err := x509.ParseCertificate(p.Recovery)
	if err != nil {
		return false, fmt.Errorf("org: organisation %s's recovery: %w", org, err)
	}
	if len(p.Entries) > orggossip.MaxGossipEntries {
		return false, fmt.Errorf("org: organisation %s's proof has %d log entries, the most is %d", org, len(p.Entries), orggossip.MaxGossipEntries)
	}
	if err := vendorPinned(org, root, rec, p.Entries); err != nil {
		return false, err
	}
	record, _, ok := orglog.RecordOf(org, p.Entries)
	if !ok {
		return false, fmt.Errorf("org: the client's proof has no genesis entry of organisation %s", org)
	}
	ps := v.Partners()
	held, moved, err := ps.Take(Pin{Genesis: org}, record, now) // written before it is used
	if err != nil {
		return false, fmt.Errorf("organisation %s: %w (the client's machine holds an older root: nfltr daemon there renews it)", org, err)
	}
	if err := ps.CheckRoot(held.ID, root); err != nil {
		return moved, fmt.Errorf("the client's root certificate: %w (the client's machine renews into its organisation's new root: nfltr daemon there)", err)
	}
	vd, err := v.pinnedVendor(org, root, rec, p.Entries)
	if err != nil {
		return moved, err
	}
	if peer.Issuers != nil {
		_ = vd.TakeIssuerCRL(peer.Issuers) // an older one is refused, the held one stays
	}
	if peer.Checkpoint != nil {
		_, _ = vd.TakeCheckpoint(peer.Checkpoint, now)
	}
	if iss, err := x509.ParseCertificate(p.Issuer); err == nil && p.CRL != nil {
		_ = vd.TakeCRL(p.CRL, iss, now)
	}
	ps.Confirm(held.ID, held.Root, vd.Stated())
	return moved, nil
}

// Stated is the signing time of the newest statement v holds of its
// root: an issuer's CRL or the member log's checkpoint (zero: none).
func (v *Verifier) Stated() time.Time {
	v.mu.Lock()
	defer v.mu.Unlock()
	var at time.Time
	for _, c := range v.crls {
		at = maxTime(at, c.this)
	}
	if v.cp != nil && v.log != nil && v.log.CheckCheckpoint(v.cp) == nil {
		at = maxTime(at, v.cp.Time())
	}
	return at
}

// heldVendor is the verifier of vendor organisation vorg when it is under
// the root this machine keeps for it; one under another root (a rotation
// another process took, or a person imported) is dropped: it admits no
// one. Callers hold mu.
func (v *Verifier) heldVendor(vorg string) *Verifier {
	vd := v.vendors[vorg]
	if vd == nil || v.partners == nil {
		return vd
	}
	if h, ok := v.partners.HeldGenesis(vorg); !ok || v.partners.Refused(h.ID) != nil || v.partners.CheckRoot(h.ID, vd.Root()) != nil {
		delete(v.vendors, vorg)
		return nil
	}
	return vd
}

// ReloadPartners reads PartnersFile again (another process of this
// machine took a rotation, or a person imported a record) and drops each
// vendor verifier that is not under the root kept now; changed: one was
// dropped, so held sessions are checked again.
func (v *Verifier) ReloadPartners() (changed bool, err error) {
	ps := v.Partners()
	ps.mu.Lock()
	err = ps.reload()
	ps.mu.Unlock()
	v.mu.Lock()
	defer v.mu.Unlock()
	for vorg := range v.vendors {
		if v.heldVendor(vorg) == nil {
			changed = true
		}
	}
	return changed, err
}

// vendorPinned: root and rec are organisation org's own certificates, as
// the rotation's record among entries says (its genesis's id is org), before
// anything is made or kept from them: rec's key is a recovery key now, and
// root is signed by its own key, which the genesis names the root, or by a
// recovery key (a rotation). A certificate only shaped like the vendor's is
// refused.
func vendorPinned(org string, root, rec *x509.Certificate, entries [][]byte) error {
	_, at, ok := orglog.RecordOf(org, entries)
	if !ok {
		return fmt.Errorf("org: the client's proof has no genesis entry of organisation %s", org)
	}
	if rk, err := orglog.KeyID(rec.PublicKey); err != nil || !slices.Contains(at.Recovery, rk) {
		return fmt.Errorf("org: the recovery certificate is not of a key organisation %s's genesis names, or its newest key change", org)
	}
	if at.Joint && at.Signers != nil {
		if k, err := orglog.KeyID(root.PublicKey); err != nil || k != at.Key || !at.Certifies(root) { // one recovery key alone certifies any key
			return fmt.Errorf("org: the root certificate is not one organisation %s's recovery keys signed", org)
		}
		return nil
	}
	if !at.Joint && root.CheckSignatureFrom(rec) == nil {
		return nil
	}
	first, err := orglog.KeyID(at.First)
	if k, kerr := orglog.KeyID(root.PublicKey); err != nil || kerr != nil || k != first || root.CheckSignatureFrom(root) != nil {
		return fmt.Errorf("org: the root certificate is not one organisation %s's root or recovery key signed", org)
	}
	return nil
}

// pinnedVendor is org's verifier holding entries: the one v holds, moved
// to root when that is a newer rotation of its root, or a new one, kept
// only once its log is org's under root. root and rec are vendorPinned.
// Of entries it takes the valid ones alone: a line no key of the vendor's
// log signed is not kept.
func (v *Verifier) pinnedVendor(org string, root, rec *x509.Certificate, entries [][]byte) (*Verifier, error) {
	v.mu.Lock()
	vd, own := v.vendors[org], v.log != nil && v.log.Org() == org
	v.mu.Unlock()
	if own {
		return nil, errors.New("org: an organisation is not its own vendor")
	}
	if vd != nil {
		if bytes.Equal(vd.Root().RawSubjectPublicKeyInfo, root.RawSubjectPublicKeyInfo) {
			_, err := vd.TakeLog(validLines(org, vd.LogLines(), entries))
			return vd, err
		}
		// The root this machine keeps for org is root, and vd is under
		// another: it moves (its CRLs and checkpoint go with the old root,
		// its log stays), or is dropped and made again below. The log comes
		// first: it names the root where two keys replace it.
		_, err := vd.TakeLog(validLines(org, vd.LogLines(), entries))
		if vd.TakeRotation(root.Raw) == nil {
			return vd, err
		}
		v.mu.Lock()
		delete(v.vendors, org) // nothing under the old root is admitted
		v.mu.Unlock()
	}
	vd, err := NewVerifier(root, rec, Fingerprint(root), Fingerprint(rec))
	if err != nil {
		return nil, err
	}
	if _, err := vd.TakeLog(validLines(org, nil, entries)); err != nil || vd.logOrg() != org {
		return nil, fmt.Errorf("org: the client's member log is not organisation %s's under its root: %v", org, err)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if h := v.vendors[org]; h != nil { // another session's, meanwhile
		return h, nil
	}
	if v.vendors == nil {
		v.vendors = map[string]*Verifier{}
	}
	v.vendors[org] = vd
	return vd, nil
}

// validLines is the lines of add that are not in held and that are valid in
// log org beside held (orglog Valid), or refused ones that a valid one follows:
// it counts only with them. With none new nothing is verified.
func validLines(org string, held, add [][]byte) [][]byte {
	have := make(map[string]bool, len(held))
	for _, l := range held {
		have[string(l)] = true
	}
	var fresh [][]byte
	for _, l := range add {
		if !have[string(l)] {
			fresh = append(fresh, l)
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	l := orglog.New(org)
	_ = l.Merge(held...)
	_ = l.Merge(fresh...) // a malformed or another log's line is dropped
	keep := map[string]bool{}
	es := heldEntries(l)
	for _, e := range slices.Backward(es) { // what follows an entry is above it
		if keep[e.id] || l.Valid(e.id) {
			keep[e.id], keep[e.Prev] = true, true
		}
	}
	return slices.DeleteFunc(fresh, func(line []byte) bool {
		e, err := orglog.Parse(line)
		return err != nil || !keep[e.ID()]
	})
}

// VendorProof is this machine's organisation as a serving machine of
// another checks it (orggossip.VendorProver): its root, recovery, issuer,
// that issuer's CRL and its log's entries (oldest first, within the
// head exchange's frame).
func (m *Identity) VendorProof() orggossip.VendorProof {
	m.ver.mu.Lock()
	root, rec := m.ver.root.Raw, RecoveryNow(m.ver.recovery, m.ver.keys()).Raw
	m.ver.mu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	p := orggossip.VendorProof{Root: root, Recovery: rec, CRL: m.crl}
	if m.cert != nil && len(m.cert.Certificate) > 1 {
		p.Issuer = m.cert.Certificate[1]
	}
	p.Entries = m.ver.gossipLines("", 0, max(0, gossipLineBytes-len(p.CRL)))
	// The rotation's record first: a log longer than one exchange carries
	// would leave its newest key change out, and the serving machine could
	// not follow the root (PartnerRoot.tla Deliver); and a change this
	// machine holds and does not go by would come before one that stands.
	if r, ok := m.ver.logRecord(); ok {
		first := [][]byte{r.Genesis}
		if len(r.Steps) > 0 {
			first = append(first, r.Steps...)
		} else if r.Rotate != nil && !slices.ContainsFunc(p.Entries, func(l []byte) bool { return bytes.Equal(l, r.Rotate) }) {
			first = append(first, r.Rotate)
		}
		if len(first) > 1 {
			p.Entries = append(first, p.Entries[min(len(p.Entries), 1):min(len(p.Entries), orggossip.MaxGossipEntries+1-len(first))]...)
		}
	}
	return p
}

// TakeVendor is Verifier.KeepVendor at the wall clock
// (orggossip.VendorTaker); news of the vendor signals Changed, so each held
// session is checked again.
func (m *Identity) TakeVendor(org string, peer orggossip.Gossip, p orggossip.VendorProof) error {
	news, err := m.ver.KeepVendor(org, peer, p, time.Now())
	if news {
		m.mu.Lock()
		m.signal()
		m.mu.Unlock()
	}
	return err
}

// unix is t in Unix seconds, 0 for the zero time (a trace line's: TLC's
// integers are 32 bits).
func unix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// heldFor is what v holds for leaf of issuer: its issuer's CRL's
// NextUpdate and whether it lists leaf, and until when its checkpoint is
// fresh (zero: none); for the trace line.
func (v *Verifier) heldFor(leaf, issuer *x509.Certificate) (next int64, rev bool, cp int64) {
	v.mu.Lock()
	if crl := v.crls[KeyFingerprint(issuer.PublicKey)]; crl != nil {
		next, rev = unix(crl.next), crl.revoked[leaf.SerialNumber.String()]
	}
	v.mu.Unlock()
	if _, until, ok := v.CheckpointTime(); ok {
		cp = unix(until)
	}
	return next, rev, cp
}

// crossSigner is who signed a cross-organisation approval: the customer's
// root (an act with no machine certificate), or a machine key the
// customer's log binds to a person its root named to approve the service
// at the place. Neither issuer's key is either (crossgrant.pv
// grant-issuer); key is the signer's member-log key ("" for the root),
// until when its certificate, checked through issuer at now, lapses
// (approver; zero for the root). Callers hold mu.
func (v *Verifier) crossSigner(sa SignedAct, a GrantAct, issuer *x509.Certificate, now time.Time) (by, key string, until time.Time, err error) {
	if len(sa.Cert) == 0 {
		if !RootSigned(v.root, append([]byte(GrantActPrefix), sa.Body...), sa.Sig) {
			return "", "", time.Time{}, errors.New("the approval is not signed by the organisation's root (a grant its earlier root signed ended when the root was rotated; ask for the access again: nfltr access request)")
		}
		return "root", "", time.Time{}, nil
	}
	person, key, until, err := v.approver(sa, issuer, now)
	if err != nil {
		return "", "", time.Time{}, err
	}
	if !slices.Contains(v.log.State().ApproversOf(a.Service, a.Where), person) {
		return "", "", time.Time{}, fmt.Errorf("%s is not an approver the root named for %s/%s", person, a.Where, a.Service)
	}
	return person, key, until, nil
}

// HeldVendors are the vendor organisations this machine holds
// (TakeVendor) that a grant it took names until after now: each one's
// organisation id (its root's, the relay's mailbox name) by its genesis
// id. The serving machine follows their CRL mailboxes
// (org/orgenrol), so a vendor's removal ends a held session in seconds.
func (v *Verifier) HeldVendors(now time.Time) map[string]string {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := map[string]string{}
	for vorg, vd := range v.vendors {
		if !now.Before(v.wanted[vorg]) {
			continue
		}
		if id, err := OrgIDOfRoot(vd.Root()); err == nil {
			out[vorg] = id
		}
	}
	return out
}

// TakeVendorCRL takes a CRL the issuer of vendor organisation vorg signed
// (its CRL mailbox): a key it lists is refused at the next check of its
// sessions (CrossGrant.tla VRemoveCrlBound).
func (v *Verifier) TakeVendorCRL(vorg string, crl []byte, issuer *x509.Certificate, now time.Time) error {
	v.mu.Lock()
	vd, ps := v.vendors[vorg], v.partners
	v.mu.Unlock()
	if vd == nil {
		return fmt.Errorf("org: this machine holds no organisation %s", vorg)
	}
	if err := vd.TakeCRL(crl, issuer, now); err != nil {
		return err
	}
	if ps != nil {
		if h, ok := ps.HeldGenesis(vorg); ok {
			ps.Confirm(h.ID, h.Root, vd.Stated())
		}
	}
	return nil
}
