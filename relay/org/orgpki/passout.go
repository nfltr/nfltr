// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// A pass to a machine of another organisation, at the issuer
// (spec/passon/PassVendor.tla Announce, ListHeld; client/orgid
// passvendor.go). The giver's machine sends the pass it signed, and the
// status lists it among the grants, by which the relay lets that
// organisation's account dial the machine it names: a gate of the relay's,
// never the access itself, which the serving machine decides from the pass.
// It is listed while its giver's own access stands by what this issuer
// holds. A machine of that organisation ends a step it signed below a pass
// listed here through the drop box, as it gives a request back.

import (
	"cmp"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// GrantPass is the act of a member's machine that has the status list a pass
// it signed to a machine of another organisation: ID the pass's, VOrg and
// Genesis that organisation's, and the pass itself beside the act
// (SignedAct.Req).
const GrantPass = "pass"

const (
	maxPassesOut      = 256 // listed at once: each is a line of the status every member reads
	maxPassesOutOfOne = 32  // ... of one giver
	// maxOutsideRevokes bounds the ended steps on the list below one pass, and
	// maxOutsideRevokesOfOrg those of one organisation: no colleague takes the
	// others' room, and no organisation another's. By the pass, which this side
	// gave: keys below it cost their maker nothing.
	maxOutsideRevokes      = 32
	maxOutsideRevokesOfOrg = 256
)

// passOut is a pass to another organisation's machine, as its giver sent it.
type passOut struct {
	GrantEntry          // Req: the pass
	steps      []string // the ids of its steps
	signers    []string // who signed each (orglog.KeyID)
	at         time.Time
}

func (g *grants) applyPass(e Entry, orgID string) {
	g.init()
	o, err := orgid.ReadOutsidePass([]byte(e.Grant.Req), orgID)
	for id, p := range g.out { // ended, and counted for no giver any more (passAsk)
		if !e.Time.Before(p.Until) && !e.Time.Before(p.at.Add(OrderLife)) {
			delete(g.out, id)
		}
	}
	if err == nil && g.out[e.Grant.ID] == nil { // one a later nfltr no longer reads opens nothing either
		g.out[e.Grant.ID] = &passOut{GrantEntry: *e.Grant, steps: o.Steps, signers: o.Signers, at: e.Time}
	}
}

// passOutWhy is why pass p opens nothing now by what this issuer holds, ""
// while nothing says so. Callers hold mu.
func (i *Issuer) passOutWhy(p *passOut, pol orgid.Policy, now time.Time) string {
	steps := len(p.signers)
	if !now.Before(p.Until) {
		return "it has ended"
	}
	if !i.held() {
		return "the issuer holds no member log"
	}
	st := i.mlog.log.State()
	for _, k := range p.signers {
		m, ok := st.Admits(k)
		if n := i.names[m.Machine]; !ok || n != nil && n.revoked { // the log's removal may wait for the root (PassVendor.tla lists-removed)
			return "somebody it stands on is no longer in place in the organisation"
		}
	}
	m, _ := st.Admits(p.signers[0])
	at := orgid.Checked{Name: strings.TrimPrefix(p.Where, orgid.KindMachine+":")}
	for k, x := range st.Machines {
		if here, ok := st.Admits(k); ok && x.Machine == at.Name { // a removed one's groups say nothing
			at.Groups = here.Groups
		}
	}
	if pol.PassesOut(orgid.Checked{Name: m.Machine, Person: m.Person, Groups: m.Groups}, at, p.Service) < steps {
		return fmt.Sprintf("no rule lets its giver pass %s/%s on to another organisation's machine that often: on the root's machine, nfltr access allow WHO %s/%s --pass-on %d --outside", at.Name, p.Service, at.Name, p.Service, steps)
	}
	for n, id := range p.steps { // as a serving machine reads the list (orgid checkPass): a step's end ends all below it
		for _, k := range append([]string{""}, p.signers[:n+1]...) {
			r, ok := i.grants.passes[id+" "+k]
			if _, carried := i.carried[hex.EncodeToString(orgid.PassSerial(i.orgID, id, k).Bytes())]; carried || ok && now.Before(r.until) {
				return "it is revoked"
			}
		}
	}
	return ""
}

// policyNow is the root's newest access policy, taken verified
// (TakePolicy). Callers hold mu.
func (i *Issuer) policyNow() (pol orgid.Policy) {
	if i.policy != nil {
		pol, _ = orgid.VerifyPolicy(*i.policy, i.root, i.orgID)
	}
	return pol
}

// passAsk logs a pass that a member's machine gave out of the organisation
// (PassVendor.tla Announce; mutant lists-unsigned). Callers hold mu.
func (i *Issuer) passAsk(a GrantAct, r GrantRequest, name, person string, cert *x509.Certificate, now time.Time) (GrantAnswer, error) {
	who := orgid.PrincipalOf(orgid.Checked{Name: name, Person: person})
	e := Entry{Time: now, Act: ActGrantPass, Name: name, Actor: person, Grant: &GrantEntry{ID: a.ID}}
	if cert == nil {
		return GrantAnswer{}, i.refuse(e, "a pass is a member machine's (its key signs it)")
	}
	o, err := orgid.ReadOutsidePass(r.Req, i.orgID)
	if err != nil {
		return GrantAnswer{}, i.refuse(e, "the pass: "+err.Error())
	}
	key, _ := orglog.KeyID(cert.PublicKey)
	vid, err := orgid.VendorOrgID([]byte(a.Genesis), o.VOrg)
	if err != nil {
		return GrantAnswer{}, i.refuse(e, "the organisation the pass is for: "+err.Error())
	}
	g := GrantEntry{ID: o.ID, Who: o.Who, Where: o.Where, Service: o.Service, Until: o.Until.UTC(), VOrg: o.VOrg, VID: vid, Req: string(r.Req), By: cmp.Or(person, name)}
	live, own, made := 0, 0, 0
	for _, p := range i.grants.out {
		if p.By == g.By && now.Before(p.at.Add(OrderLife)) {
			made++
		}
		if now.Before(p.Until) {
			live++
			if p.By == g.By {
				own++
			}
		}
	}
	why := ""
	switch {
	case o.ID != a.ID || o.VOrg != a.VOrg:
		why = "the act names another pass than it carries"
	case o.Signers[len(o.Signers)-1] != key:
		why = "another machine signed that pass: the one that gave it sends it"
	case i.held() && i.mlog.log.Org() == o.VOrg:
		why = "the pass calls this organisation another one: a colleague's names none"
	case i.grants.out[o.ID] != nil && i.grants.out[o.ID].Req == g.Req: // sent again
		return GrantAnswer{Request: a.ID, Until: g.Until}, nil
	case i.grants.out[o.ID] != nil:
		why = "a pass of that id is listed already"
	case made >= MaxRequestsADay:
		why = fmt.Sprintf("%s made %d passes to other organisations in %s, the most one makes: pass it on again later", who, made, OrderLife)
	case o.Signed.After(now.Add(ClockSkew)): // one of the days to come outlives every revoke of today
		why = "the pass is signed for a time to come: set the clock of the machine that gave it"
	case own >= maxPassesOutOfOne:
		why = fmt.Sprintf("%s has %d passes to other organisations that have not ended, the most one has: wait until one ends", who, own)
	case live >= maxPassesOut:
		why = fmt.Sprintf("%d passes to other organisations have not ended, the most the issuer lists: wait until one ends", live)
	}
	if why == "" {
		if no := i.passOutWhy(&passOut{GrantEntry: g, steps: o.Steps, signers: o.Signers}, i.policyNow(), now); no != "" {
			why = "pass " + o.ID + ": " + no
		}
	}
	if why != "" {
		return GrantAnswer{}, i.refuse(e, why)
	}
	e.Grant = &g
	if err := i.commit(e); err != nil {
		return GrantAnswer{}, err
	}
	return GrantAnswer{Request: a.ID, Until: g.Until}, nil
}

// statusPasses are the passes to other organisations' machines that stand at
// now, as grants with no certificate: who presents one presents the pass.
// Callers hold mu.
func (i *Issuer) statusPasses(now time.Time) []StatusGrant {
	var gs []StatusGrant
	pol := i.policyNow()
	for _, p := range i.grants.out {
		if i.passOutWhy(p, pol, now) == "" { // PassVendor.tla lists-revoked
			gs = append(gs, StatusGrant{Request: p.ID, Who: p.Who, Where: p.Where, Service: p.Service, By: p.By, Until: p.Until, VOrg: p.VOrg, VID: p.VID})
		}
	}
	slices.SortFunc(gs, func(a, b StatusGrant) int { return strings.Compare(a.Request, b.Request) })
	return gs
}

// outsideRevoke lists step a.ID as revoked by the machine of another
// organisation that signed it, below a pass listed here (PassVendor.tla
// Tell). The pass comes beside the act. Callers hold mu.
func (i *Issuer) outsideRevoke(a GrantAct, r GrantRequest, name, person string, cert *x509.Certificate, now time.Time) (GrantAnswer, error) {
	e := Entry{Time: now, Act: ActGrantRevoke, Name: name, Actor: person, Grant: &GrantEntry{ID: a.ID}}
	key, _ := orglog.KeyID(cert.PublicKey)
	vid, err := orgid.VendorOrgID([]byte(a.Genesis), a.VOrg)
	if err != nil {
		return GrantAnswer{}, i.refuseStranger(e, "the machine's organisation: "+err.Error())
	}
	var end time.Time
	found, below := false, ""
	for _, p := range i.grants.out {
		if p.VOrg == a.VOrg && now.Before(p.Until) {
			if end, found = orgid.StandsOn(r.Req, []byte(p.Req), i.orgID, a.ID, key); found {
				if p.Until.Before(end) {
					end = p.Until
				}
				below = p.ID
				break
			}
		}
	}
	by, held, own := "organisation "+vid, 0, 0
	for _, p := range i.grants.passes {
		if p.by == by && now.Before(p.until) {
			held++
			if p.below == below {
				own++
			}
		}
	}
	_, done := i.grants.passes[a.ID+" "+key]
	why := ""
	switch {
	case !found: // one answer for all: it says nothing of what is listed
		why = "that machine gave no pass " + a.ID + " on access of this organisation that still runs"
	case done:
		why = "pass " + a.ID + " is revoked already"
	case !now.Before(end):
		why = "pass " + a.ID + " has ended"
	case own >= maxOutsideRevokes, held >= maxOutsideRevokesOfOrg:
		why = fmt.Sprintf("%d passes below pass %s are revoked and have not ended, and %d of %s, the most the list holds of one: whoever gave pass %s can end it, which ends all below it", own, below, held, by, below)
	}
	if why != "" {
		return GrantAnswer{}, i.refuseStranger(e, why)
	}
	e.Name, e.Actor = clip(name, maxRefusalField), clip(person, maxRefusalField)
	e.Grant = &GrantEntry{ID: a.ID, Who: by, Key: key, Below: below, Until: end.UTC()}
	if err := i.commit(e); err != nil {
		return GrantAnswer{}, err
	}
	return GrantAnswer{Request: a.ID, VID: vid, Until: end}, nil
}
