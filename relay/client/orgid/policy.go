// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// The organisation's access rules (the relay server's GroupMirror spec
// PeerRuleAdmits, PeerRuleStaleBound; spec/proverif/svc_access.pv query 4,
// BIND:svc.rulesig, BIND:svc.apprpol): who may use which service, and who approves
// access to it, as the root signed them (`nfltr access allow` on the root's
// machine). The issuer carries the root's newest policy in its signed status, so the
// relay can withhold or replay one only within the status's life (TakeStatus): it
// can forge none. The serving agent's check is an exact match of the client's
// certified principal against the rules: no expression language.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/orghosted"
)

// PolicyPrefix is what the root's policy signature covers before the
// body. It is not DER (an x509 TBS starts with 0x30) and no other signed
// message's prefix.
const PolicyPrefix = "nfltr-org-policy-v1\x00"

// statusPrefix is what the issuer's status signature covers before the
// body (relay org orgpki.SignedStatus).
const statusPrefix = "nfltr-org-status-v1\x00"

// RulesLife is how long a status's access rules admit after the issuer
// signed it (its At, by the serving machine's clock), whatever its CRL's
// life: a rule the root removed stops admitting within RulesLife even
// when the relay withholds every push and serves an older signed status
// again. The issuer signs a status every minute while it runs and a
// machine reads the relay's copy every StatusEvery, so the status a
// machine holds is a few minutes old; with the issuer stopped, or out of
// reach, for RulesLife no rule admits until it is heard from. A member the
// relay's hosted signer renews is admitted by the root's version, for as
// long after the stamp that names it. An hour
// while one process is the issuer: its restart or a short outage ends no
// session.
const RulesLife = 60 * time.Minute

// RulesWarnAge: a machine warns (Rules.Stale) once the status it holds
// was signed this long ago, half of RulesLife: the issuer signs one every
// minute, so it stopped or its status does not reach this machine.
const RulesWarnAge = 30 * time.Minute

// StatusEvery is how often a machine reads the relay's copy of the status
// (and at every change it takes): well under RulesLife, so one failed
// read does not end the rules.
const StatusEvery = 2 * time.Minute

// RulesStale starts a serving machine's refusal of a client once the
// rules it holds ended (RulesLife after their status's signing): the
// machine cannot tell an issuer that stopped from a relay that serves an
// older status again.
const RulesStale = "access rules are stale: the organisation issuer is unreachable or the relay is replaying an older status"

// StampStale starts that refusal of a client the relay renewed: its rules
// ended RulesLife after the hosted signer's stamp.
const StampStale = "access rules are stale: the relay's hosted signer has not confirmed them for an hour, or the relay is replaying an older stamp"

// MaxPolicyRules bounds a policy's rules and approver entries each.
const MaxPolicyRules = 1000

// The kinds of a principal or a place, as "<kind>:<name>".
const (
	KindGroup   = "group"
	KindMachine = "machine"
	KindPerson  = "person"
)

// AnyService is a rule's Service for every service of its place.
const AnyService = "*"

// Policy is the root's access policy for the organisation, every rule and
// approver entry at once (Number: the root's count, higher wins).
type Policy struct {
	OrgID     string     `json:"org_id"`
	Number    int64      `json:"number"`
	Rules     []Rule     `json:"rules"`
	Approvers []Approver `json:"approvers,omitempty"`
	// Machines is how many machines a person who is no admin may have (0: as
	// many as they like). The issuer holds a new machine to it as it appends
	// the machine's entry (relay org orgpki; spec/rootheld/MachineLimit.tla):
	// a machine the member log holds is a member whatever this says, so one
	// from before, which does not read it, admits no more for it.
	Machines int `json:"machines,omitempty"`
}

// Rule lets Who use Service at Where: Who a "group:", "machine:" or
// "person:" principal, Where a "group:" or "machine:" place (the serving
// machine, or every machine of a group), Service a service name or
// AnyService. Pass is how many steps Who may pass that access on for
// (pass.go); none: it is for Who only. A machine from before passed-on
// access does not read Pass: the rule lets Who in there, and nobody Who
// passes it to.
type Rule struct {
	Who     string `json:"who"`
	Where   string `json:"where"`
	Service string `json:"service"`
	Pass    int    `json:"pass,omitempty"`
	// Outside: Who may pass it on to another organisation's machine too
	// (passvendor.go). A machine from before does not read it, and lets no
	// outsider in.
	Outside bool `json:"outside,omitempty"`
}

// Access is r without how it may be passed on: whom it lets use what.
func (r Rule) Access() Rule {
	r.Pass, r.Outside = 0, false
	return r
}

// Approver names the persons who approve a grant of Service at Where
// (nfltr access request; the issuer checks an approval against it).
type Approver struct {
	Where   string   `json:"where"`
	Service string   `json:"service"`
	People  []string `json:"people"`
}

// SignedPolicy is a Policy's JSON bytes and the root's signature over
// PolicyPrefix and them.
type SignedPolicy struct {
	Body []byte `json:"body"`
	Sig  []byte `json:"sig"`
}

// ErrPolicy is a policy a reader refuses.
var ErrPolicy = errors.New("organisation access policy refused")

// Valid reports why p is not a policy a root may sign, nil when it is.
func (p Policy) Valid() error {
	if p.OrgID == "" || p.Number < 1 {
		return fmt.Errorf("%w: it names no organisation or number", ErrPolicy)
	}
	if len(p.Rules) > MaxPolicyRules || len(p.Approvers) > MaxPolicyRules {
		return fmt.Errorf("%w: more than %d rules or approver entries", ErrPolicy, MaxPolicyRules)
	}
	if p.Machines < 0 {
		return fmt.Errorf("%w: a person may have %d machines", ErrPolicy, p.Machines)
	}
	for _, r := range p.Rules {
		if !principal(r.Who, KindGroup, KindMachine, KindPerson) || !principal(r.Where, KindGroup, KindMachine) || !serviceName(r.Service) {
			return fmt.Errorf("%w: rule %s %s/%s", ErrPolicy, r.Who, r.Where, r.Service)
		}
		if r.Outside && r.Pass == 0 {
			return fmt.Errorf("%w: rule %s %s/%s lets nobody pass it on, so nobody outside the organisation either", ErrPolicy, r.Who, r.Where, r.Service)
		}
		if r.Pass < 0 || r.Pass > MaxPassSteps {
			return fmt.Errorf("%w: rule %s %s/%s: access may be passed on 0 to %d times, not %d", ErrPolicy, r.Who, r.Where, r.Service, MaxPassSteps, r.Pass)
		}
	}
	for _, a := range p.Approvers {
		if !principal(a.Where, KindGroup, KindMachine) || !serviceName(a.Service) || a.Service == AnyService || len(a.People) == 0 ||
			slices.ContainsFunc(a.People, func(n string) bool { return !principal(KindPerson+":"+n, KindPerson) }) {
			return fmt.Errorf("%w: approvers of %s/%s", ErrPolicy, a.Where, a.Service)
		}
	}
	return nil
}

func principal(s string, kinds ...string) bool {
	k, n, ok := strings.Cut(s, ":")
	return ok && n != "" && slices.Contains(kinds, k) && !strings.ContainsAny(n, " /:\x00")
}

func serviceName(s string) bool { return s != "" && !strings.ContainsAny(s, " /:\x00") }

// RootSigned reports whether sig is root's key's signature of msg (an
// ECDSA root signs its SHA-256, an Ed25519 root the message).
func RootSigned(root *x509.Certificate, msg, sig []byte) bool {
	return orghosted.KeySigned(root.PublicKey, msg, sig)
}

// VerifyPolicy is the policy sp carries when root signed it, of the
// organisation orgID, and valid (BIND:svc.rulesig: a rule only under the
// root's key, svc_access.pv mutant rule-unsigned).
func VerifyPolicy(sp SignedPolicy, root *x509.Certificate, orgID string) (Policy, error) {
	if !RootSigned(root, append([]byte(PolicyPrefix), sp.Body...), sp.Sig) {
		return Policy{}, fmt.Errorf("%w: not the organisation root's signature", ErrPolicy)
	}
	var p Policy
	if err := json.Unmarshal(sp.Body, &p); err != nil {
		return Policy{}, fmt.Errorf("%w: %v", ErrPolicy, err)
	}
	if p.OrgID != orgID {
		return Policy{}, fmt.Errorf("%w: it is organisation %q's, not %q's", ErrPolicy, p.OrgID, orgID)
	}
	return p, p.Valid()
}

// Admits reports whether a rule lets client (a checked certificate: its
// name, groups and person) use service on the serving machine self (its
// own name and groups).
func (p Policy) Admits(client, self Checked, service string) bool {
	_, ok := p.admitting(client, self, service)
	return ok
}

// admitting is the first rule of p that admits client to service on self.
func (p Policy) admitting(client, self Checked, service string) (Rule, bool) {
	i := slices.IndexFunc(p.Rules, func(r Rule) bool {
		return (r.Service == service || r.Service == AnyService) && matches(r.Who, client) && matches(r.Where, self)
	})
	if i < 0 {
		return Rule{}, false
	}
	return p.Rules[i], true
}

// everyGroup is the group every machine of an organisation is in unless
// its owner chose others (nfltr org init's default): a rule whose subject
// is it names nobody in particular.
const everyGroup = "all"

// naming is the first rule of p that names client for service on the
// machine self, each of the three itself: its place is the machine self
// (never a group of machines), its service is service (never AnyService)
// and its subject is client's machine, person or a group other than
// everyGroup. Only such a rule gives a shell (Rules.admitShell): the first
// rule of an organisation, all all/*, and build-box/* admit a session to
// the service and nobody to its command prompt (the relay server's
// GroupMirror spec ShellAdmits; mutant shell-wildcard).
func (p Policy) naming(client, self Checked, service string) (Rule, bool) {
	i := slices.IndexFunc(p.Rules, func(r Rule) bool {
		return r.Service == service && service != AnyService &&
			self.Name != "" && r.Where == KindMachine+":"+self.Name &&
			r.Who != KindGroup+":"+everyGroup && matches(r.Who, client)
	})
	if i < 0 {
		return Rule{}, false
	}
	return p.Rules[i], true
}

// matches reports whether a "<kind>:<name>" principal names c: one of its
// groups, its machine name, or its person.
func matches(who string, c Checked) bool {
	k, n, _ := strings.Cut(who, ":")
	switch k {
	case KindGroup:
		return slices.Contains(c.Groups, n)
	case KindMachine:
		return c.Name == n
	case KindPerson:
		return c.Person != "" && c.Person == n
	}
	return false
}

// Approves reports whether the policy names person an approver of service
// at where (a "group:" or "machine:" place; BIND:svc.apprpol: an approval
// counts only by an approver the root's policy names for that service,
// svc_access.pv mutant policy-unsigned).
func (p Policy) Approves(person, where, service string) bool {
	return person != "" && slices.ContainsFunc(p.Approvers, func(a Approver) bool {
		return a.Where == where && a.Service == service && slices.Contains(a.People, person)
	})
}

// StatusIssuer is the issuer certificate a signed status carries, when
// sig is that certificate's key's signature of body (relay org
// orgpki.CheckStatusSignature): nothing about the organisation without a
// check of that certificate to the root.
func StatusIssuer(body, sig []byte) (*x509.Certificate, error) {
	var st struct {
		Issuer []byte `json:"issuer"`
	}
	if err := json.Unmarshal(body, &st); err != nil {
		return nil, err
	}
	iss, err := x509.ParseCertificate(st.Issuer)
	if err != nil {
		return nil, fmt.Errorf("its issuer certificate: %w", err)
	}
	pub, ok := iss.PublicKey.(ed25519.PublicKey)
	if !ok || !ed25519.Verify(pub, append([]byte(statusPrefix), body...), sig) {
		return nil, errors.New("not signed by its issuer certificate's key")
	}
	return iss, nil
}

// heldPolicy is the policy of the newest status an Identity took: the
// status's signing time and its life (RulesLife from its signing, capped
// by its CRL's NextUpdate and its issuer's NotAfter).
type heldPolicy struct {
	at, until time.Time
	policy    Policy
	root      *x509.Certificate    // the root it was taken under: its rules end with it
	stamped   bool                 // the hosted version's: at is its stamp's (hostedRules)
	members   map[string]time.Time // the keys (orglog.KeyID) the status names: the end of its newest certificate, zero: revoked (names)
}

// statusPolicy is the policy of a relay org orgpki.SignedStatus (JSON)
// when the status is the organisation's: signed by an issuer certificate
// v would admit (under its root, unexpired at now, not on the root's CRL
// of issuers), of v's organisation, unexpired at now, carrying
// a policy the root signed (none: no rules). Freshness is the caller's
// (newer At only).
func statusPolicy(msg []byte, v *Verifier, now time.Time) (heldPolicy, error) {
	var sm struct {
		Body []byte `json:"body"`
		Sig  []byte `json:"sig"`
	}
	if err := json.Unmarshal(msg, &sm); err != nil {
		return heldPolicy{}, fmt.Errorf("%w: %v", ErrPolicy, err)
	}
	iss, err := StatusIssuer(sm.Body, sm.Sig)
	if err != nil {
		return heldPolicy{}, fmt.Errorf("%w: the status: %v", ErrPolicy, err)
	}
	v.mu.Lock()
	root, orgID := v.root, v.orgID
	_, err = v.verify(iss, nil, "", now)
	v.mu.Unlock()
	if err != nil {
		return heldPolicy{}, fmt.Errorf("%w: the status's issuer certificate is not one of the organisation root's in force: %v", ErrPolicy, err)
	}
	var st struct {
		OrgID string    `json:"org_id"`
		At    time.Time `json:"at"`
		CRL   struct {
			NextUpdate time.Time `json:"next_update"`
		} `json:"crl"`
		Policy  *SignedPolicy `json:"policy"`
		Members []struct {
			Key      string    `json:"key"`
			NotAfter time.Time `json:"not_after"`
			Revoked  bool      `json:"revoked"`
		} `json:"members"`
	}
	if err := json.Unmarshal(sm.Body, &st); err != nil {
		return heldPolicy{}, fmt.Errorf("%w: %v", ErrPolicy, err)
	}
	if st.OrgID != orgID {
		return heldPolicy{}, fmt.Errorf("%w: the status is organisation %q's, not %q's", ErrPolicy, st.OrgID, orgID)
	}
	h := heldPolicy{at: st.At, root: root, members: map[string]time.Time{}}
	for _, m := range st.Members {
		if k := memberKeyID(m.Key); k != "" {
			switch end, named := h.members[k]; {
			case m.Revoked || named && end.IsZero(): // revoked under one name is revoked
				h.members[k] = time.Time{}
			case m.NotAfter.After(end):
				h.members[k] = m.NotAfter
			}
		}
	}
	if st.Policy != nil {
		if h.policy, err = VerifyPolicy(*st.Policy, root, orgID); err != nil {
			return heldPolicy{}, err
		}
		if err := v.ShowRules(*st.Policy); err != nil { // the root's own number, also in a status that lapsed
			return heldPolicy{}, err
		}
	}
	until := st.At.Add(RulesLife)
	if st.CRL.NextUpdate.Before(until) {
		until = st.CRL.NextUpdate
	}
	if iss.NotAfter.Before(until) {
		until = iss.NotAfter
	}
	if !now.Before(until) {
		return heldPolicy{}, fmt.Errorf("%w: the status of %s lapsed at %s", ErrPolicy, st.At.Format(time.RFC3339), until.Format(time.RFC3339))
	}
	h.until = until
	return h, nil
}

// Rules are the access rules of the newest organisation status a serving
// machine took (Take), for its check of a client (AdmitClient); the zero value
// holds none, and admits nobody. Identity and relay org orgmachine.Machine
// each hold one.
type Rules struct {
	mu   sync.Mutex
	held *heldPolicy
	// The newest status time this machine took under the root of
	// fingerprint floorRoot (MarksFile): an older status is refused after a
	// restart too. The rules' number is the verifier's (Verifier.Newest).
	floorRoot string
	floorAt   time.Time
	warned    bool  // Stale said so of the status held
	none      error // why there are none (hostedRules); nil: no status yet
}

// under is the rules r took under root, lapsed or not; nil: none.
func (r *Rules) under(root *x509.Certificate) *Policy {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.held == nil || !r.held.root.Equal(root) {
		return nil
	}
	return &r.held.policy
}

// number is the number of the rules r took under root; -1: none taken.
func (r *Rules) number(root *x509.Certificate) int64 {
	if p := r.under(root); p != nil {
		return p.Number
	}
	return -1
}

// Take takes the organisation's signed status msg (relay org
// orgpki.SignedStatus, JSON; the relay's copy) for its access rules: one
// an issuer of v's root signed, of v's organisation, unexpired, newer
// than the one held under that root (GroupMirror.tla PeerTake: mutants
// peer-rule-unsigned, peer-rule-older): higher rules, or the same under a
// later status. Rules held under a rotated-out root are replaced whatever
// their number (RulesFollowRotation). took: it is newer, the caller's
// sessions are to be checked again.
func (r *Rules) Take(msg []byte, v *Verifier, now time.Time) (took bool, err error) {
	return r.Keep(msg, v, now, nil)
}

// Keep is Take with keep (nil: none), the caller's durable write of msg,
// run once msg is newer and before r holds it: keep's error is returned
// with r unchanged (Verifier.KeepCRL).
func (r *Rules) Keep(msg []byte, v *Verifier, now time.Time, keep func() error) (took bool, err error) {
	h, err := statusPolicy(msg, v, now)
	if err != nil {
		return false, err
	}
	if n := v.Newest().Rules; h.policy.Number < n && v.Root().Equal(h.root) { // RulesFloor.tla TakeList
		return false, fmt.Errorf("the status (of %s) carries access rules %d, older than the newest this machine was shown (%d): a replay, or the issuer does not carry the root's newest rules", h.at.UTC().Format(time.RFC3339), h.policy.Number, n)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.floorRoot == Fingerprint(h.root) && h.at.Before(r.floorAt) {
		return false, fmt.Errorf("the status of %s is older than the newest this machine took (of %s): a replay", h.at.UTC().Format(time.RFC3339), r.floorAt.UTC().Format(time.RFC3339))
	}
	// Newer: higher rules (the issuer numbers them up only), or the same
	// rules under a later status (a later life). A status the relay
	// replays is not newer.
	if old := r.held; old != nil && old.root.Equal(h.root) && (h.policy.Number < old.policy.Number || h.policy.Number == old.policy.Number && !h.at.After(old.at)) {
		return false, nil
	}
	if err := kept(keep); err != nil {
		return false, err
	}
	r.held = &h
	r.warned = false
	return true, nil
}

// Stale is a warning, once for each status held, when the status r holds
// was signed RulesWarnAge or more before now: its rules end RulesLife
// after its signing and from then no rule admits. Nil while it is
// younger, when r holds none, and after it has warned of this status.
func (r *Rules) Stale(now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.held == nil || r.warned || now.Sub(r.held.at) < RulesWarnAge {
		return nil
	}
	r.warned = true
	return fmt.Errorf("the organisation's status this machine holds was signed %s ago (the issuer signs one every minute) and its access rules end at %s: from then no access rule admits. The organisation issuer is unreachable or the relay is replaying an older status. Keep nfltr running on the issuer's machine (nfltr daemon install there; nfltr org status there says whether it serves), and check this machine reaches its relay (nfltr status)",
		now.Sub(r.held.at).Round(time.Minute), r.held.until.UTC().Format(time.RFC3339))
}

// fresh is the policy r holds when it may admit at now: taken under the
// root ver pins now, not yet ended, and no older than the newest ver was
// shown (RulesFloor.tla Goes); else why no rule
// admits (fail closed with no rules, lapsed ones or a rotated-out
// root's). admit's and admitShell's first check.
func (r *Rules) fresh(ver *Verifier, now time.Time) (*heldPolicy, error) {
	ver.mu.Lock()
	root := ver.root
	ver.mu.Unlock()
	r.mu.Lock()
	pol := r.held
	r.mu.Unlock()
	switch {
	case pol == nil && r.none != nil:
		return nil, r.none
	case pol == nil || !pol.root.Equal(root):
		return nil, errors.New("no access rules from the organisation's status yet: fail closed (the agent reads it from the relay)")
	case pol.stamped && !now.Before(pol.until):
		return nil, fmt.Errorf("%s (stamp of %s, its rules ended at %s)", StampStale, pol.at.Format(time.RFC3339), pol.until.Format(time.RFC3339))
	case !now.Before(pol.until):
		return nil, fmt.Errorf("%s (status of %s, its rules ended at %s)", RulesStale, pol.at.Format(time.RFC3339), pol.until.Format(time.RFC3339))
	}
	ver.mu.Lock()
	defer ver.mu.Unlock()
	if err := ver.rulesBehind(pol.policy.Number); err != nil {
		return nil, err
	}
	return pol, nil
}

// admit admits client (a checked certificate) to one of services on self
// (the serving machine's name and groups) by a rule (GroupMirror.tla
// PeerRuleAdmits) taken under the root ver pins now: fail
// closed with no rules, lapsed ones or a rotated-out root's
// (RulesFollowRotation). until is the earlier of the client certificate's
// and the rules' ends; rule is the one that admitted.
func (r *Rules) admit(client, self Checked, services []string, ver *Verifier, now time.Time) (until time.Time, rule Rule, err error) {
	pol, err := r.fresh(ver, now)
	if err != nil {
		return time.Time{}, Rule{}, err
	}
	for _, s := range services {
		if rule, ok := pol.policy.admitting(client, self, s); ok {
			if client.Until.Before(pol.until) {
				return client.Until, rule, nil
			}
			return pol.until, rule, nil
		}
	}
	return time.Time{}, Rule{}, fmt.Errorf("no access rule lets %s use %s/%s (nfltr access allow on the root's machine)", client.Name, self.Name, strings.Join(services, ","))
}

// passing is the rule of p by which giver has service on self and may pass
// it on the most times; outside: of those that let outsiders in alone, and
// inside is then the most times another rule gives (-1: none does).
func (p Policy) passing(giver, self Checked, service string, outside bool) (rule Rule, inside int) {
	inside = -1
	for _, x := range p.Rules {
		if x.Service != service && x.Service != AnyService || !matches(x.Who, giver) || !matches(x.Where, self) {
			continue
		}
		if outside && !x.Outside {
			inside = max(inside, x.Pass)
			continue
		}
		if rule.Who == "" || x.Pass > rule.Pass {
			rule = x
		}
	}
	return rule, inside
}

// PassesOut is how many steps the rules let giver pass service on self on
// for when one of them is for another organisation's machine; 0: none.
func (p Policy) PassesOut(giver, self Checked, service string) int {
	rule, _ := p.passing(giver, self, service, true)
	return rule.Pass
}

// errNoRule: no rule gives the access asked about.
var errNoRule = errors.New("no access rule")

// givesOn is how many steps giver, a member checked now, may pass its access
// to service on self on for, by the rules r holds (fresh, as admit), and
// until when they stand; 0: it has the access for itself only. An error: it
// has none. Of several rules that give the access, the widest counts: rule.
// outside: only a rule that lets outsiders in counts (Rule.Outside); with
// the access by others alone the error is errPassInside, with their steps.
func (r *Rules) givesOn(giver, self Checked, service string, outside bool, ver *Verifier, now time.Time) (steps int, rule Rule, until time.Time, err error) {
	pol, err := r.fresh(ver, now)
	if err != nil {
		return 0, Rule{}, time.Time{}, err
	}
	rule, inside := pol.policy.passing(giver, self, service, outside)
	if rule.Who == "" && inside >= 0 {
		return inside, Rule{}, pol.until, errPassInside
	}
	if rule.Who == "" {
		return 0, Rule{}, time.Time{}, fmt.Errorf("%w: none lets %s use %s/%s", errNoRule, giver.Name, self.Name, service)
	}
	return rule.Pass, rule, pol.until, nil
}

// names is until when r's status, fresh as admit's, says that key
// (orglog.KeyID) is a member's, not revoked and under a certificate that has
// not ended; an error when it does not: it names 2,000 machines at most, and a
// hosted version's rules none. The certificate's end is the issuer's word,
// which the key's holder cannot choose: a sign-in that ended, or a machine
// that does not renew, stays named for as long as nobody removes it.
func (r *Rules) names(key string, ver *Verifier, now time.Time) (time.Time, error) {
	pol, err := r.fresh(ver, now)
	if err != nil {
		return time.Time{}, err
	}
	if end := pol.members[key]; now.Before(end) { // lapse-ignored
		return minTime(pol.until, end), nil
	} else if !end.IsZero() {
		return time.Time{}, fmt.Errorf("its certificate ended at %s and was not renewed: it counts again once that machine is on and renews it, or its person signs in again", end.UTC().Format(time.RFC3339))
	}
	return time.Time{}, errors.New("the organisation's status does not name its key as a member's in force")
}

// memberKeyID is the orglog.KeyID of a key as a status writes it
// (orglog.EncodeKey: its SPKI, base64); "" when it is none.
func memberKeyID(encoded string) string {
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(der) == 0 {
		return ""
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// admitShell admits client, as the agent named it from the certificate its
// TLS admitted, to a login with no SSH key on service of the machine self:
// by a rule that names the three (Policy.naming), taken under ver's root and
// fresh, as admit; until is the rules' end (the certificate's is the
// session's, which the agent holds).
func (r *Rules) admitShell(client, self Checked, service string, ver *Verifier, now time.Time) (time.Time, error) {
	pol, err := r.fresh(ver, now)
	if err != nil {
		return time.Time{}, err
	}
	if _, ok := pol.policy.naming(client, self, service); !ok {
		return time.Time{}, &NoShellRuleError{Client: client.Name, Machine: self.Name, Service: service}
	}
	return pol.until, nil
}

// NoShellRuleError: no access rule names Client for Service on Machine, so
// Client gets no shell there without an SSH key.
type NoShellRuleError struct{ Client, Machine, Service string }

func (e *NoShellRuleError) Error() string {
	return fmt.Sprintf("no access rule names %s for %s/%s: a login with no SSH key needs a rule naming this machine and this service, and a rule for every service or every machine is none (on the root's machine: %s)",
		e.Client, e.Machine, e.Service, e.Next())
}

// Next is the command that signs the rule.
func (e *NoShellRuleError) Next() string {
	return fmt.Sprintf("nfltr access allow %s %s/%s", e.Client, e.Machine, e.Service)
}

// AdmitShell is a serving machine's admission of client to a login with no
// SSH key on its service (the embedded SSH server of nfltr serve --ssh;
// Identity and relay org orgmachine.Machine CheckShell): client is who the
// agent named from the certificate its TLS admitted, never a name the peer
// sent. It needs a rule naming client, the machine self and service
// themselves, among the rules that admit a session: the status's, or for
// a hosted organisation its delegation's. No grant gives a shell. until is
// when the rules end: the caller checks again then and at each change.
func AdmitShell(ver *Verifier, rules *Rules, client, self Checked, service string, now time.Time) (time.Time, error) {
	if client.Name == "" || self.Name == "" || !serviceName(service) {
		return time.Time{}, errors.New("no caller, machine or service named: no shell")
	}
	until, err := rules.admitShell(client, self, service, ver, now)
	if err == nil {
		return until, nil
	}
	if until, herr := ver.hostedRules(rules, now).admitShell(client, self, service, ver, now); herr == nil {
		return until, nil
	}
	return time.Time{}, err
}
