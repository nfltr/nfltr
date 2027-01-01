// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// Access that its holder passes on (spec/passon/PassOn.tla, spec/proverif/passon.pv). A
// pass is a list of signed steps: "key K may use this service on this
// machine until then, and N steps may follow"; K signs the next one. The
// last key opens the session and presents the pass in one more certificate
// after its own (passOf), where a direct grant travels too. The serving
// machine decides alone: readPass takes a chain apart and checks what its
// signatures say, pass.admit is the decision, a function of the chain and
// of what the machine holds (passFacts), and checkPass gathers that.
// A pass is made, taken and presented in passgive.go.
//
// Access is for its holder only until the root says otherwise, once for
// each rule (Rule.Pass).

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

// passPrefix is the domain of a step's signature: no other signed message's
// prefix, so a step is never an approval and an approval never a step
// (passon.pv one-prefix).
const passPrefix = "nfltr-org-pass-v1\x00" // #nosec G101 -- a signature domain, no credential

const passURIPath = "/pass/"

// MaxPassSteps bounds the steps of a pass, the giver's first.
const MaxPassSteps = 3

const (
	// maxOutsideName bounds whom a step to another organisation names: the
	// issuer's status carries it to every member.
	maxOutsideName = 200

	maxPassSize = 16 << 10       // its bytes
	passLife    = 2 * time.Hour  // a step that names no end
	maxRunFor   = 24 * time.Hour // a step for one command (KindKey)
)

// KindKey is the kind of whom a step names when its key is no member's:
// "key:<name>", a key that the giver's nfltr made for one command and keeps
// in its own process. The name is the giver's word. Such a step is the last,
// and nobody can be removed for it: it ends by its time, its revoke, or with
// whoever passed the access on.
const KindKey = "key"

var runName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

// runOf is the command's name in who, a step's; ok: it is one's.
func runOf(who string) (name string, ok bool) {
	name, ok = strings.CutPrefix(who, KindKey+":")
	return name, ok && runName.MatchString(name)
}

// The refusals of a pass, each its own error. Each text says what the
// person does about it.
var (
	errPassForm    = errors.New("the pass is not one nfltr made: ask whoever gave it for a new one")
	errPassOrg     = errors.New("the pass is another organisation's: it opens nothing here")
	errPassAway    = errors.New("the pass was passed on out of the organisation it was given to, or to one command there: it opens nothing that way")
	errPassInside  = errors.New("the giver may pass this on to colleagues only, and the pass is for another organisation's machine: the owner lets outsiders in with nfltr access allow --outside")
	errPassOwnKey  = errors.New("the pass calls a key another organisation's that was this organisation's own: ask for access as a member")
	errPassLink    = errors.New("a step of the pass is not signed by the key the step before names, or belongs to another pass: ask whoever gave it for a new one")
	errPassLife    = fmt.Errorf("a step of the pass runs longer than %d days from its signing, the most: ask for a shorter one", int(MaxGrantFor/(24*time.Hour)))
	errPassRunLife = fmt.Errorf("the pass runs a command for longer than %d hours, the most", int(maxRunFor/time.Hour))
	errPassRun     = errors.New("the pass is for one command's key, which passes nothing on and is no member's")
	errPassHolder  = errors.New("the pass is for another machine's key: use it on the machine it was given to")
	errPassHere    = errors.New("the pass is for another machine or service")
	errPassEarly   = errors.New("the pass has not started")
	errPassEnded   = errors.New("the pass has ended: ask whoever gave it for another")
	errPassRevoked = errors.New("the pass was revoked: ask whoever gave it for another")
	errPassMember  = errors.New("somebody the pass stands on is no longer in place in the organisation: ask somebody who has the access for another")
	errPassGiver   = errors.New("whoever gave the pass has no access here now, so what they passed on has none: ask somebody who has the access")
	errPassOff     = errors.New("the giver's access is for them only and cannot be passed on: ask for access of your own (nfltr access request)")
	errPassSteps   = errors.New("the pass was passed on more often than allowed: ask whoever had it first for one of your own")
	errPassStale   = errors.New("this machine's list of revoked access is too old to take a pass: it needs a newer one from the relay (nfltr status says whether it reaches it)")
)

// passStep is one step's signed body: its JSON, in this order and no other
// form (canonical). The fields a GrantAct has mean what they mean there.
type passStep struct {
	OrgID   string    `json:"org_id"`
	ID      string    `json:"id"`
	Who     string    `json:"who"`   // the principal of the member whose key Key is, or KindKey's
	Where   string    `json:"where"` // one machine
	Service string    `json:"service"`
	Key     string    `json:"key"`            // orglog.KeyID: who uses it, or signs the next step
	VOrg    string    `json:"vorg,omitempty"` // another organisation Key is of: its member log's genesis id (GrantAct.VOrg)
	At      time.Time `json:"at"`
	NB      time.Time `json:"nb"`
	Until   time.Time `json:"until,omitzero"` // none: passLife from NB
	More    int       `json:"more,omitempty"` // how many steps may follow
	Up      string    `json:"up,omitempty"`   // passUp of the step before; none on the first
}

// end is when s ends.
func (s passStep) end() time.Time {
	if s.Until.IsZero() {
		return s.NB.Add(passLife)
	}
	return s.Until
}

// passUp is what a step says of the one before it: the SHA-256 of the key
// that signed that one (orglog.KeyID) and of its body. The body alone does
// not say who signed it: another giver could sign the same words, and what
// was passed on below the first would stand on the second (passon.pv
// up-body-only).
func passUp(signer string, body []byte) string {
	sum := sha256.Sum256(append([]byte("nfltr-org-pass-up-v1\x00"+signer+"\x00"), body...))
	return hex.EncodeToString(sum[:])
}

// pass is a chain readPass took apart: its steps from the giver's on, and
// the key and certificate that signed each. The signatures and the links
// between the steps are checked; nothing else is.
type pass struct {
	steps   []passStep
	signers []string // orglog.KeyID
	certs   []*x509.Certificate
	ups     []string // passUp of each: who signed it, and its every word
}

var (
	passID  = regexp.MustCompile(`^p-[0-9a-f]{16,32}$`)
	passKey = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// readPass reads a pass of organisation orgID: a JSON list of SignedAct,
// one to MaxPassSteps, each over a passStep. There is one form of each
// pass: an unknown or doubled field, another order, spacing or encoding is
// refused, so no two readers see two passes in the same bytes.
func readPass(raw []byte, orgID string) (pass, error) {
	var acts []SignedAct
	if len(raw) > maxPassSize || !canonical(raw, &acts) || len(acts) == 0 || len(acts) > MaxPassSteps {
		return pass{}, errPassForm
	}
	var p pass
	up := ""
	for i, sa := range acts {
		var s passStep
		if len(sa.Req) != 0 || sa.Passkey != nil || !canonical(sa.Body, &s) {
			return pass{}, errPassForm
		}
		c, err := x509.ParseCertificate(sa.Cert)
		if err != nil {
			return pass{}, errPassForm
		}
		signer, err := orglog.KeyID(c.PublicKey)
		if err != nil {
			return pass{}, errPassForm
		}
		_, run := runOf(s.Who)
		switch {
		case s.OrgID != orgID:
			return pass{}, errPassOrg
		case !passID.MatchString(s.ID) || !passKey.MatchString(s.Key) || s.More < 0 || s.More >= MaxPassSteps,
			!principal(s.Who, KindPerson, KindMachine) && !run || s.VOrg != "" && (!passKey.MatchString(s.VOrg) || !outsideName(s.Who) && !run) || !onePlace(s.Where, s.Service),
			slices.ContainsFunc(p.steps, func(o passStep) bool { return o.ID == s.ID }):
			return pass{}, errPassForm
		case i > 0 && p.steps[i-1].VOrg != "" && s.VOrg != p.steps[i-1].VOrg, s.VOrg != "" && run: // PassVendor.tla leaves-again
			return pass{}, errPassAway
		case s.At.IsZero() || s.NB.Before(s.At) || !s.end().After(s.NB):
			return pass{}, errPassForm
		case s.end().Sub(s.At) > MaxGrantFor:
			return pass{}, errPassLife
		case run && s.end().Sub(s.At) > maxRunFor:
			return pass{}, errPassRunLife
		case !RootSigned(c, append([]byte(passPrefix), sa.Body...), sa.Sig):
			return pass{}, errPassLink
		case s.Up != up:
			return pass{}, errPassLink
		case i > 0 && p.steps[i-1].Key != signer:
			return pass{}, errPassLink
		}
		p.steps, p.signers, p.certs = append(p.steps, s), append(p.signers, signer), append(p.certs, c)
		up = passUp(signer, sa.Body)
		p.ups = append(p.ups, up)
	}
	return p, nil
}

// out is the first step of p that names another organisation's key, -1 when
// none does. Its signer is the last of this organisation's; every step after
// it names the same organisation (readPass).
func (p pass) out() int {
	return slices.IndexFunc(p.steps, func(s passStep) bool { return s.VOrg != "" })
}

// onePlace: where is one machine and service one service, by names that a
// command takes as they are. They reach other people's terminals, in commands
// they are told to run, so a step with any other name is none.
func onePlace(where, service string) bool {
	machine, ok := strings.CutPrefix(where, KindMachine+":")
	return ok && agentservices.ValidLabel(machine) && agentservices.ValidName(service)
}

// canonical reads raw into v when raw is exactly the JSON v encodes to.
func canonical(raw []byte, v any) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return false
	}
	b, err := json.Marshal(v)
	return err == nil && bytes.Equal(b, raw)
}

// passMember is a key's place in the organisation, as this machine knows
// it: whom a step names it by, and until when the machine may go by that.
type passMember struct {
	who   string
	until time.Time
}

// passFacts is all a decision on a pass depends on beside the pass.
type passFacts struct {
	now      time.Time
	self     string   // this machine's name
	services []string // the session's
	holder   string   // the key the session proved (orglog.KeyID)

	// The giver's own access to the service, by the access rules this
	// machine holds: whether it has it now, until when these rules stand,
	// and how many steps they allow in all (0: for the giver only).
	giver      bool
	giverUntil time.Time
	giverSteps int
	outside    bool // these rules let the giver pass it on out of the organisation

	// away: nothing is known yet of the organisation that p's later steps
	// name; admit then decides on everything else (checkPass).
	away bool

	known   map[string]bool            // the keys the organisation's log ever named: never a command's
	members map[string]passMember      // by key; a key that is absent has no place
	revoked map[string]map[string]bool // by step: whose revokes of it this machine holds (rootRevoker: the root's, or a list's)
	admins  map[string]bool            // the keys whose revoke ends any step

	list time.Time     // when the list of revoked access this machine holds lapses; zero: none
	most time.Duration // the root's longest time for the service; 0: none set
}

// admit decides whether the session that proved f.holder stands on p, and
// until when: the smallest of every limit. It is the whole question at the
// session's opening and again at each change and each end (PassOn.tla
// Admits); a step that claims more than the one before it gives no more.
func (p pass) admit(f passFacts) (until time.Time, err error) {
	last := len(p.steps) - 1
	if last < 0 || p.steps[last].Key != f.holder { // PassOn.tla any-holder
		return time.Time{}, errPassHolder
	}
	until = minTime(f.giverUntil, f.list)
	for _, s := range p.steps {
		if s.Where != KindMachine+":"+f.self || !slices.Contains(f.services, s.Service) || s.Service != p.steps[0].Service { // last-service-only
			return time.Time{}, errPassHere
		}
	}
	for i, s := range p.steps {
		end := s.end()
		if f.most > 0 {
			end = minTime(end, s.NB.Add(f.most))
		}
		if f.now.Before(s.NB) {
			return time.Time{}, fmt.Errorf("%w: it starts at %s", errPassEarly, s.NB.UTC().Format(time.RFC3339))
		}
		if !f.now.Before(end) { // no-end-check, last-end-only
			return time.Time{}, fmt.Errorf("%w (%s, given to %s, ended %s)", errPassEnded, s.ID, s.Who, end.UTC().Format(time.RFC3339))
		}
		until = minTime(until, end)
		for by := range f.revoked[s.ID] {
			if by == rootRevoker || f.admins[by] || slices.Contains(p.signers[:i+1], by) { // anyone-revokes, revoke-by-signer-only, admin-revoke-ignored
				return time.Time{}, fmt.Errorf("%w (%s, given to %s)", errPassRevoked, s.ID, s.Who)
			}
		}
	}
	if m, ok := f.members[p.signers[0]]; !ok || !f.now.Before(m.until) { // giver-loss-ignored
		return time.Time{}, fmt.Errorf("%w (whoever gave %s)", errPassMember, p.steps[0].ID)
	}
	for i, s := range p.steps { // everybody a step names: who signed the next one, and the holder
		if s.VOrg != "" && f.known[s.Key] { // PassVendor.tla own-key-as-outsider: one removed here does not come back that way
			return time.Time{}, errPassOwnKey
		}
		if s.VOrg != "" && f.away {
			continue
		}
		if _, run := runOf(s.Who); run {
			if i != last || f.known[s.Key] { // run-passes-on, run-unchecked
				return time.Time{}, errPassRun
			}
			continue // no member's: nobody would say that it lost its place
		}
		m, ok := f.members[s.Key]
		if !ok || m.who != s.Who || !f.now.Before(m.until) { // middle-loss-ignored, holder-loss-ignored
			return time.Time{}, fmt.Errorf("%w (%s)", errPassMember, s.Who)
		}
		until = minTime(until, m.until)
	}
	until = minTime(until, f.members[p.signers[0]].until)
	switch {
	case !f.giver || !f.now.Before(f.giverUntil): // stranger-starts, giver-end-ignored
		return time.Time{}, errPassGiver
	case f.giverSteps <= 0:
		return time.Time{}, errPassOff
	case p.out() >= 0 && !f.outside: // PassVendor.tla outside-by-colleagues-rule, outside-switch-ignored
		return time.Time{}, errPassInside
	case len(p.steps) > f.giverSteps: // rule-steps-ignored
		return time.Time{}, errPassSteps
	}
	for i, s := range p.steps {
		if last-i > s.More { // steps-unchecked, steps-of-parent
			return time.Time{}, fmt.Errorf("%w (%s may be followed by %d)", errPassSteps, s.ID, s.More)
		}
	}
	if !f.now.Before(f.list) { // no-lapse
		return time.Time{}, errPassStale
	}
	return until, nil
}

// by is p in an audit record's words (AdmittedBy): every step in order. vid
// is the id of the other organisation its steps name.
func (p pass) by(giver, vid string) string {
	var out []string
	for _, s := range p.steps {
		who := s.Who
		if name, run := runOf(who); run {
			who = strconv.Quote(name) // the giver's word
		}
		if s.VOrg != "" { // a name that organisation gave, beside the organisation this machine checked
			who += " of " + vid
		}
		out = append(out, "pass "+s.ID+" by "+giver+" for "+who)
		giver = who
	}
	return strings.Join(out, ", ")
}

// isPass: c has a pass's URI SAN (any, however malformed): never a
// machine's or an issuer's certificate.
func isPass(c *x509.Certificate) bool {
	return slices.ContainsFunc(c.URIs, func(u *url.URL) bool { return strings.HasPrefix(u.Path, passURIPath) })
}

// passURI is the URI SAN of the certificate that carries the pass raw of
// organisation orgID, whose last step is id: the certificate the session's
// key signs and presents after its own ones.
func passURI(orgID, id string, raw []byte) *url.URL {
	return &url.URL{Scheme: "nfltr", Host: Domain(orgID), Path: passURIPath + id, RawQuery: url.Values{"chain": {base64.RawURLEncoding.EncodeToString(raw)}}.Encode()}
}

// passOf is the pass certificate c carries for organisation orgID, which
// says no more than its URI (one form, passURI's).
func passOf(c *x509.Certificate, orgID string) (pass, error) {
	if len(c.URIs) != 1 || len(c.DNSNames) != 0 || len(c.EmailAddresses) != 0 || len(c.IPAddresses) != 0 {
		return pass{}, errPassForm
	}
	u := c.URIs[0]
	raw, err := base64.RawURLEncoding.DecodeString(u.Query().Get("chain"))
	if err != nil {
		return pass{}, errPassForm
	}
	p, err := readPass(raw, orgID)
	if err != nil {
		return pass{}, err
	}
	if u.String() != passURI(orgID, p.steps[len(p.steps)-1].ID, raw).String() {
		return pass{}, errPassForm
	}
	return p, nil
}

// checkPass admits client (leaf, checked, its session's issuer) to one of
// services on self by the pass certificate c carries. status is the access
// rules this machine took with the organisation's status. by is
// AdmittedBy's words. A command's session has no member's certificate:
// client is zero then, and issuer nil. So has one of another organisation's
// machine, whose own issuer is vissuer (passvendor.go).
func (v *Verifier) checkPass(c, leaf, issuer, vissuer *x509.Certificate, client, self Checked, services []string, status *Rules, now time.Time) (until time.Time, by string, err error) {
	p, err := passOf(c, v.orgID)
	if err != nil {
		return time.Time{}, "", err
	}
	if !bytes.Equal(c.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
		return time.Time{}, "", errPassHolder
	}
	f := passFacts{now: now, self: self.Name, services: services, members: map[string]passMember{}, known: map[string]bool{}, revoked: map[string]map[string]bool{}, admins: map[string]bool{}}
	if f.holder, err = orglog.KeyID(leaf.PublicKey); err != nil {
		return time.Time{}, "", errPassHolder
	}
	out := p.out()
	if client.Name == "" && out < 0 && p.steps[len(p.steps)-1].Who != leaf.Subject.CommonName {
		return time.Time{}, "", errPassRun // its own word against the giver's
	}
	switch {
	case out >= 0: // the list that speaks for the session is the giver's: another organisation's says nothing here
		issuer = v.passIssuer(p.certs[out])
	case client.Name != "":
		f.members[f.holder] = passMember{who: v.grantPrincipal(client), until: client.Until}
	default: // ... that of the member who started the command
		issuer = v.passIssuer(p.certs[len(p.certs)-1])
	}
	var lost []error // why a signer has no place, for the refusal's text
	var giver Checked
	for i, key := range p.signers {
		if out >= 0 && i > out {
			break // the other organisation's: checkOutside
		}
		id, err := v.passPlace(p.certs[i], key, status, now)
		if err != nil {
			lost = append(lost, err)
			continue
		}
		f.members[key] = passMember{who: v.grantPrincipal(id), until: id.Until}
		if i == 0 {
			giver = id
		}
	}
	rules := status
	if Hosted(p.certs[0]) { // the rules a member the relay renewed is admitted by (admitClient)
		rules = v.hostedRules(status, now)
	}
	var gerr error
	if giver.Name != "" {
		f.giverSteps, _, f.giverUntil, gerr = rules.givesOn(giver, self, p.steps[0].Service, out >= 0, v, now)
		f.giver = gerr == nil || errors.Is(gerr, errPassInside)
		f.outside = out >= 0 && gerr == nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.log == nil {
		return time.Time{}, "", ErrNoMemberLog
	}
	st := v.log.State()
	for key := range st.Admins {
		f.admins[key] = ApprovesAny(st, key)
	}
	f.most = st.ApproverCaps[orglog.Place{Service: p.steps[0].Service, Place: p.steps[0].Where}]
	for i, s := range p.steps {
		f.known[s.Key] = st.Knew(s.Key)
		f.revoked[s.ID] = map[string]bool{}
		for key := range v.grantRevs[s.ID] {
			f.revoked[s.ID][key] = true
		}
		for _, key := range p.signers[:i+1] {
			if v.passListed(s.ID, key) {
				f.revoked[s.ID][key] = true
			}
		}
		if v.passListed(s.ID, "") {
			f.revoked[s.ID][rootRevoker] = true
		}
	}
	if crl := v.sessionCRL(issuer); crl != nil {
		f.list = crl.next
	}
	vid := ""
	if out >= 0 { // everything this organisation says first: only then is the other one asked, or taken up
		f.away = true
		if until, err = p.admit(f); err == nil {
			if vid, err = v.checkOutside(p, leaf, vissuer, f, now); err != nil {
				return time.Time{}, "", err
			}
		}
		f.away = err != nil
	}
	if err == nil {
		until, err = p.admit(f)
	}
	passTrace(p, f, until, err)
	switch {
	case errors.Is(err, errPassMember) && len(lost) > 0:
		return time.Time{}, "", fmt.Errorf("%w: %v", err, errors.Join(lost...))
	case errors.Is(err, errPassGiver) && gerr != nil:
		return time.Time{}, "", fmt.Errorf("%w: %v", err, gerr)
	case err != nil:
		return time.Time{}, "", err
	}
	for i, key := range p.signers { // a revoke of theirs reaches this machine by their mailbox (followRevokes); of another organisation's, by the issuer's list
		if out >= 0 && i > out {
			break
		}
		v.follow(key, p.steps[i].end())
	}
	return until, p.by(f.members[p.signers[0]].who, vid), nil
}

// passPlace is the place of key, which signed a step under certificate c:
// as a session of its own would be checked now, or, once c has ended, as the
// organisation's newest status names the key, which stands for RulesLife after
// its signing, and the member log. A key the status does not name, or names as
// revoked, has none, nor has one whose newest certificate ended: when a step
// was signed is its signer's word, so one from before that end cannot be told
// from one dated back. c is one the organisation made, in either case
// (certifiedOnce).
func (v *Verifier) passPlace(c *x509.Certificate, key string, status *Rules, now time.Time) (Checked, error) {
	id, err := v.Check(c, v.passIssuer(c), Peer{}, now)
	if err == nil || now.Before(c.NotAfter) {
		return id, err
	}
	if cerr := v.certifiedOnce(c, now); cerr != nil { // ended-certificate-unchecked
		return Checked{}, cerr
	}
	until, serr := status.names(key, v, now)
	if serr != nil {
		return Checked{}, fmt.Errorf("%w; %v", err, serr)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.log == nil {
		return Checked{}, ErrNoMemberLog
	}
	m, ok := v.log.State().Admits(key)
	if !ok {
		return Checked{}, errNotInLog(c.Subject.CommonName)
	}
	cp, err := v.fresh(now)
	if err != nil {
		return Checked{}, err
	}
	if err := v.clockOK(now); err != nil {
		return Checked{}, err
	}
	return Checked{Name: m.Machine, Groups: slices.Clone(m.Groups), Person: m.Person, Until: minTime(until, cp)}, nil
}

// certifiedOnce is why c, a certificate that has ended, is none that an issuer
// of the organisation, or its hosted signer, made.
func (v *Verifier) certifiedOnce(c *x509.Certificate, now time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if Hosted(c) {
		if v.hosted != nil {
			if h := v.hosted.Held(); h != nil && ed25519.Verify(h.Delegate, c.RawTBSCertificate, c.Signature) {
				return nil
			}
		}
	} else if iss := v.issuerFor(c, nil); iss != nil { // it signed c
		return v.verifyIssuer(iss, now)
	}
	return fmt.Errorf("%s: the organisation did not make its certificate", c.Subject.CommonName)
}

// passIssuer is the issuer to check c through (issuerFor).
func (v *Verifier) passIssuer(c *x509.Certificate) *x509.Certificate {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.issuerFor(c, nil)
}
