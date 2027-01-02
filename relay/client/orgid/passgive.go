// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// A pass on the side of the people who use it: a member's machine signs one (GivePass), or has
// one command use it with a key made for that command (RunPass); the other
// member's machine takes it (TakePass) and its sessions present it
// (PassCertificate); and whoever signed a step, or a step above it, revokes
// it (RevokePass; spec/passon/PassRevokes.tla). What is checked here only
// spares a person a refusal later: the serving machine decides (pass.go).

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgaudit"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/client/termtext"
)

const (
	passesTaken = "passes.jsonl"       // the passes this machine took, one a line, 0600
	passesGiven = "passes-given.jsonl" // ... and the ones it gave, whole chains
	passesLock  = "passes.lock"        // held while either file is changed, and while revokes are published

	passLinePrefix = "nfltr-pass1." // #nosec G101 -- the line format prefix, not a credential

	// passKept is how long an ended pass stays in the files: the person
	// who asks why a service refuses them reads that it ended.
	passKept = 7 * 24 * time.Hour
)

// PassIDPrefix starts the id of every step of a pass, and no request's.
const PassIDPrefix = "p-"

// Pass is access one member passed on, as its giver's or its holder's
// machine shows it: the last step of its chain.
type Pass struct {
	ID      string    `json:"id"`
	Service string    `json:"service"`
	Machine string    `json:"machine"`
	By      string    `json:"by"`            // the member who signed the last step: a person's address, or a machine's name
	For     string    `json:"for"`           // whom it is for, the same way; a command's name when Run
	Run     bool      `json:"run,omitempty"` // for one command, not a member
	Until   time.Time `json:"until"`         // when it ends at the latest: the earliest end of its steps
	More    int       `json:"more"`          // how many more times it may be passed on
	Steps   int       `json:"steps"`         // how often the access was passed on, this one included
	Revoked bool      `json:"revoked,omitempty"`
	// VOrg is the organisation the last step's key is of when that is not the
	// one that serves: its member log's genesis id. Org is the organisation
	// that serves, when it is not this machine's own.
	VOrg string `json:"vorg,omitempty"`
	Org  string `json:"org,omitempty"`
	// ByOutside: By is of organisation Org, so it is that person's own word.
	ByOutside bool `json:"by_outside,omitempty"`

	// To is the machine GivePass made it for (a pass read back names none).
	To string `json:"-"`

	raw []byte
}

// Target is the service, as commands name it.
func (p Pass) Target() string { return p.Machine + "/" + p.Service }

// Giver is who passed it on, as a line names them: a person of another
// organisation by their own word, quoted, with that organisation's id.
func (p Pass) Giver() string {
	if p.ByOutside {
		return termtext.Quote(p.By) + " of organisation " + p.Org
	}
	return p.By
}

// Over is whether p opens nothing any more at now.
func (p Pass) Over(now time.Time) bool { return p.Revoked || !now.Before(p.Until) }

// PassAsk is what a member wants to pass on.
type PassAsk struct {
	Service, Machine string        // the service, and the machine that serves it
	To               string        // the member machine it is for (GivePass), or the address of a person with one
	For              time.Duration // how long; 0 with Until zero: two hours, or less when the giver's own access ends before
	Until            time.Time     // or until when
	More             int           // how many more times its holder may pass it on
	Org              string        // the organisation whose machine it is, when not this machine's own: on a pass this one holds there
}

// PassRefusal is why a member cannot pass access on, take it or revoke it:
// Text for the person, whole, with what to do next.
type PassRefusal struct{ Text string }

func (e *PassRefusal) Error() string { return e.Text }

func refusal(format string, a ...any) error { return &PassRefusal{fmt.Sprintf(format, a...)} }

// GivePass signs a pass of a.Service on a.Machine for the member machine
// a.To, on this machine's own access by a rule or on a pass it holds, keeps
// it, and returns the line to send.
func (m *Identity) GivePass(a PassAsk, now time.Time) (line string, p Pass, err error) {
	st, err := m.logState()
	if err != nil {
		return "", Pass{}, err
	}
	to, ok := memberNamed(st, a.To)
	if !ok {
		var why string
		if to, why = personsOne(st, a.To); why != "" && a.Org != "" {
			return "", Pass{}, refusal("%s. Access that another organisation passed to you goes to your colleagues only", why)
		} else if why != "" {
			return "", Pass{}, refusal("%s. For somebody of another organisation, give the line that nfltr access key prints there", why)
		}
	}
	a.To = to.Machine
	step := passStep{Who: m.ver.grantPrincipal(Checked{Name: to.Machine, Person: to.Person}), Key: to.Key}
	if a.Org != "" {
		step.VOrg = m.ver.logOrg()
	}
	raw, p, err := m.give(st, a, step, false, now)
	if err != nil {
		return "", Pass{}, err
	}
	p.To = to.Machine
	return passLinePrefix + base64.RawURLEncoding.EncodeToString(raw), p, nil
}

// GiveOutside is GivePass for the key to of another organisation's machine.
// act is for this organisation's issuer, whose status then lists the pass, by
// which the relay lets that machine's account dial (org/orgpki GrantPass). The
// pass is kept before anybody is told of it, so it can be revoked however the
// telling goes: only when the issuer said no is it to be dropped (ForgetGiven).
func (m *Identity) GiveOutside(a PassAsk, to OutsideKey, now time.Time) (line string, p Pass, act SignedAct, err error) {
	raw, p, err := m.giveOutside(a, to, false, now)
	if err != nil {
		return "", Pass{}, SignedAct{}, err
	}
	act, _, _, err = m.signAct(GrantAct{OrgID: m.orgID, Act: "pass", ID: p.ID, VOrg: to.VOrg, Genesis: to.Genesis, Until: p.Until.UTC()}, now)
	if err != nil {
		return "", Pass{}, SignedAct{}, err
	}
	act.Req = raw
	return passLinePrefix + base64.RawURLEncoding.EncodeToString(raw), p, act, nil
}

// TryOutside is why GiveOutside would refuse now, nil when it would not; it
// keeps nothing.
func (m *Identity) TryOutside(a PassAsk, to OutsideKey, now time.Time) error {
	_, _, err := m.giveOutside(a, to, true, now)
	return err
}

func (m *Identity) giveOutside(a PassAsk, to OutsideKey, try bool, now time.Time) (raw []byte, p Pass, err error) {
	st, err := m.logState()
	if err != nil {
		return nil, Pass{}, err
	}
	if to.VOrg == m.ver.logOrg() {
		return nil, Pass{}, refusal("that key is of your own organisation: name the machine (nfltr machines lists them)")
	}
	if st.Knew(to.Key) {
		return nil, Pass{}, refusal("that key was a machine's of your own organisation, so it is not let in as another's: ask %s for the key of another machine", to.Name())
	}
	a.To = to.Name()
	return m.give(st, a, passStep{Who: to.Who, Key: to.Key, VOrg: to.VOrg}, try, now)
}

// RunPass signs a pass for one command, named name, and returns an identity
// that opens its service with a key made here and kept nowhere else: the
// command itself never sees it. Close the command's sessions, then
// RevokePass(p.ID).
func (m *Identity) RunPass(a PassAsk, name string, now time.Time) (run *Identity, p Pass, err error) {
	if _, ok := runOf(KindKey + ":" + name); !ok {
		return nil, Pass{}, refusal("%q cannot name a command in the audit: use lowercase letters, digits, dots and dashes, at most 32 (--name)", name)
	}
	if a.More != 0 {
		return nil, Pass{}, refusal("a command passes nothing on: leave --more out")
	}
	if a.Org != "" {
		return nil, Pass{}, refusal("access that another organisation passed to you is for its holder: open it with nfltr forward %s/%s, and start the command yourself", a.Machine, a.Service)
	}
	st, err := m.logState()
	if err != nil {
		return nil, Pass{}, err
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, Pass{}, err
	}
	id, err := orglog.KeyID(pub)
	if err != nil {
		return nil, Pass{}, err
	}
	raw, p, err := m.give(st, a, passStep{Who: KindKey + ":" + name, Key: id}, false, now)
	if err != nil {
		return nil, Pass{}, err
	}
	tmpl := &x509.Certificate{SerialNumber: PassSerial(m.orgID, p.ID, ""), Subject: pkix.Name{CommonName: KindKey + ":" + name},
		NotBefore: now.Add(-passSkew), NotAfter: p.Until, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		return nil, Pass{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, Pass{}, err
	}
	if run, err = Load(m.dir); err != nil {
		return nil, Pass{}, err
	}
	p.raw = raw
	run.run = &runKey{cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pass: p}
	return run, p, nil
}

// runKey is the key of one command and the pass it uses.
type runKey struct {
	cert tls.Certificate
	pass Pass
}

// isRun: c is a command's own certificate, which says nothing but that its
// key is one: no member's name holds a colon.
func isRun(c *x509.Certificate) bool {
	_, ok := runOf(c.Subject.CommonName)
	return ok
}

// plainRun: the command's certificate c names the command and nothing else.
// Its own key signed it, and what it names is what the service, the audit and
// the rules for a shell read of the caller (agent callerOf, orgaudit WhoOf).
func plainRun(c *x509.Certificate) bool {
	return len(c.Subject.Names) == 1 && len(c.EmailAddresses) == 0 && len(c.DNSNames) == 0 && len(c.IPAddresses) == 0 && len(c.URIs) == 0
}

// passSkew is how far before its signing a step starts, for a serving
// machine whose clock runs behind.
const passSkew = time.Minute

// give signs step s, which names whom it is for, under the giver's own
// access, with a's limits, and keeps the pass, unless it only tries.
func (m *Identity) give(st *orglog.State, a PassAsk, s passStep, try bool, now time.Time) ([]byte, Pass, error) {
	cert, err := m.Certificate()
	if err != nil {
		return nil, Pass{}, err
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, Pass{}, errors.New("this machine's organisation key cannot sign")
	}
	own, err := orglog.KeyID(cert.Leaf.PublicKey)
	if err != nil {
		return nil, Pass{}, err
	}
	if s.VOrg != "" && Hosted(cert.Leaf) {
		return nil, Pass{}, errHostedOutside
	}
	target := a.Machine + "/" + a.Service
	if s.Key == own {
		return nil, Pass{}, refusal("%s is this machine: it has the access already", a.To)
	}
	if _, ok := memberNamed(st, a.Machine); !ok && a.Org == "" {
		return nil, Pass{}, refusal("%q is no machine of your organisation: a pass is for one machine's service (nfltr services lists them)", a.Machine)
	}
	if !serviceName(a.Service) || a.Service == AnyService {
		return nil, Pass{}, refusal("%q is not one service: name one (nfltr services lists them)", target)
	}
	acts, up, most, end, err := m.mayGive(st, cert, a, s.VOrg != "" && a.Org == "", now)
	if err != nil {
		return nil, Pass{}, err
	}
	if a.More < 0 || a.More > most-1 {
		if most <= 1 {
			return nil, Pass{}, refusal("you may pass %s on, but not let others pass it on again: leave --more out", target)
		}
		return nil, Pass{}, refusal("%s may be passed on %d more times after you at most: --more %d", target, most-1, most-1)
	}
	at := now.Add(-passSkew).UTC().Truncate(time.Second)
	life := MaxGrantFor
	if _, run := runOf(s.Who); run {
		life = maxRunFor
	}
	last := minTime(end, at.Add(life))
	if a.Org != "" { // its machines hear nothing of this one once its certificate ended (checkOutside)
		last = minTime(last, cert.Leaf.NotAfter)
	}
	if limit := st.ApproverCaps[orglog.Place{Service: a.Service, Place: KindMachine + ":" + a.Machine}]; limit > 0 {
		last = minTime(last, at.Add(limit))
	}
	until := a.Until
	switch {
	case !a.Until.IsZero():
	case a.For > 0:
		until = now.Add(a.For)
	default:
		until = minTime(now.Add(passLife), last)
	}
	until = until.UTC().Truncate(time.Second)
	switch {
	case !until.After(now):
		return nil, Pass{}, refusal("the pass would end before it starts (%s)", until.Local().Format(passTime))
	case until.After(last):
		return nil, Pass{}, refusal("the pass would run past %s, the latest you can give %s until: --until %q", last.Local().Format(passTime), target, last.Local().Format("2006-01-02 15:04"))
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, Pass{}, err
	}
	s.OrgID, s.ID, s.Where, s.Service = cmp.Or(a.Org, m.orgID), PassIDPrefix+hex.EncodeToString(id), KindMachine+":"+a.Machine, a.Service
	s.At, s.NB, s.Until, s.More, s.Up = at, at, until, a.More, up
	body, err := json.Marshal(s)
	if err != nil {
		return nil, Pass{}, err
	}
	sig, err := crypto.SignMessage(signer, rand.Reader, append([]byte(passPrefix), body...), signOpts(signer))
	if err != nil {
		return nil, Pass{}, err
	}
	raw, err := json.Marshal(append(acts, SignedAct{Body: body, Sig: sig, Cert: cert.Certificate[0]}))
	if err != nil {
		return nil, Pass{}, err
	}
	p, err := m.shown(raw)
	if err != nil {
		return nil, Pass{}, err // never signed something no machine reads
	}
	if s.VOrg != "" { // the other organisation can check no certificate of the relay's (crossSigned, checkOutside)
		if c, err := readPass(raw, s.OrgID); err != nil || slices.ContainsFunc(c.certs, Hosted) {
			return nil, Pass{}, refusal("the relay renewed the certificate of somebody who passed %s to you while the organisation's issuer was off, and no other organisation can check such a one: ask them for a new pass now that it runs (nfltr up on its machine)", target)
		}
	}
	unlock, err := m.lockPasses()
	if err != nil {
		return nil, Pass{}, err
	}
	defer unlock()
	given, err := m.passesIn(passesGiven, now)
	if err != nil {
		return nil, Pass{}, err
	}
	live := 0
	for _, g := range given { // a revoked one counts until its time: its revoke is still told
		if now.Before(g.Until.Add(passSkew)) {
			live++
		}
	}
	if live >= maxPassRevokes { // PassRevokes.tla gives-past-bound
		return nil, Pass{}, refusal("you gave %d passes that have not reached their end, the most a serving machine keeps track of: wait until one ends, or give shorter ones (--for)", live)
	}
	if try {
		return raw, p, nil
	}
	return raw, p, m.keepPasses(passesGiven, append(given, p))
}

// passTime is how a person reads when a pass ends.
const passTime = "Mon 2 Jan 15:04" // #nosec G101 -- a time format, not a credential

func signOpts(k crypto.Signer) crypto.SignerOpts {
	if _, ok := k.Public().(ed25519.PublicKey); ok {
		return crypto.Hash(0)
	}
	return crypto.SHA256
}

// mayGive is what the machine of cert may pass on of a's service: the steps
// it stands on and the next one's Up (none on a rule), how many steps may
// follow, and until when. outside: the next one is another organisation's.
func (m *Identity) mayGive(st *orglog.State, cert *tls.Certificate, a PassAsk, outside bool, now time.Time) (acts []SignedAct, up string, steps int, end time.Time, err error) {
	target := a.Machine + "/" + a.Service
	far := now.Add(MaxGrantFor)
	n, rule, rerr := 0, Rule{}, error(errNoRule)
	if a.Org == "" {
		n, rule, rerr = m.ownRule(st, cert, a.Service, a.Machine, outside, now)
	}
	if n > 0 && rerr == nil {
		return nil, "", n, far, nil
	}
	taken, err := m.passesIn(passesTaken, now)
	if err != nil {
		return nil, "", 0, time.Time{}, err
	}
	best := Pass{}
	for _, p := range taken { // the newest that may go on
		if p.Org == a.Org && p.Target() == target && !p.Over(now) && p.More > 0 {
			best = p
		}
	}
	switch {
	case best.ID != "" && outside && !m.goesOut(st, best, a):
		return nil, "", 0, time.Time{}, refusal("%s's pass lets you hand %s to colleagues only. The owner can change that: nfltr access allow WHO %s --pass-on N --outside", best.Giver(), target, target)
	case best.ID != "":
		if err := json.Unmarshal(best.raw, &acts); err != nil {
			return nil, "", 0, time.Time{}, err
		}
		own, _ := orglog.KeyID(cert.Leaf.PublicKey)
		p, err := readPass(best.raw, cmp.Or(a.Org, m.orgID))
		if err != nil || p.steps[len(p.steps)-1].Key != own {
			return nil, "", 0, time.Time{}, errPassHolder
		}
		last := acts[len(acts)-1]
		return acts, passUp(p.signers[len(p.signers)-1], last.Body), best.More, best.Until, nil
	case errors.Is(rerr, errPassInside):
		return nil, "", 0, time.Time{}, refusal("You may not pass %s on to another organisation. The owner can change that: nfltr access allow WHO %s --pass-on N --outside, with your address or group for WHO", target, target)
	case rerr == nil:
		_, who, _ := strings.Cut(rule.Who, ":")
		_, where, _ := strings.Cut(rule.Where, ":")
		return nil, "", 0, time.Time{}, refusal("Your access to %s is for you only. The owner can change that: nfltr access allow %s '%s/%s' --pass-on 1", target, who, where, rule.Service)
	}
	ask := target
	if a.Org != "" {
		ask = "--org " + a.Org + " " + target
	}
	for _, p := range taken {
		if p.Org == a.Org && p.Target() == target && !p.Over(now) {
			return nil, "", 0, time.Time{}, refusal("%s let you use %s, and it goes no further. Ask %s for a pass with --more 1, or ask for access of your own: nfltr access request %s", p.Giver(), target, p.Giver(), ask)
		}
	}
	if a.Org != "" {
		return nil, "", 0, time.Time{}, refusal("this machine holds no pass for %s of organisation %s, so there is none to pass on (a grant is for you only): nfltr access lists what it holds", target, a.Org)
	}
	if !errors.Is(rerr, errNoRule) { // the rules themselves: no word on what this machine has
		return nil, "", 0, time.Time{}, rerr
	}
	return nil, "", 0, time.Time{}, refusal("You have no access to %s by a rule, so there is none to pass on (a time-limited grant is for you only). Ask for it: nfltr access request %s", target, target)
}

// goesOut: the rule that p stands on lets its giver pass a's service out of the
// organisation, by the newest status this machine took.
func (m *Identity) goesOut(st *orglog.State, p Pass, a PassAsk) bool {
	c, err := readPass(p.raw, m.orgID)
	pol := m.rules.under(m.ver.Root())
	if err != nil || pol == nil {
		return false
	}
	giver, _ := st.Admits(c.signers[0])
	at, _ := memberNamed(st, a.Machine)
	return pol.PassesOut(Checked{Name: giver.Machine, Person: giver.Person, Groups: giver.Groups}, Checked{Name: a.Machine, Groups: at.Groups}, a.Service) > len(c.steps)
}

// ownRule is givesOn for this machine itself, by the newest status it took.
func (m *Identity) ownRule(st *orglog.State, cert *tls.Certificate, service, machine string, outside bool, now time.Time) (steps int, rule Rule, err error) {
	var issuer *x509.Certificate
	if len(cert.Certificate) > 1 {
		if issuer, err = x509.ParseCertificate(cert.Certificate[1]); err != nil {
			return 0, Rule{}, err
		}
	}
	rules := &m.rules
	if Hosted(cert.Leaf) {
		issuer, rules = nil, m.ver.hostedRules(rules, now)
	}
	me, err := m.ver.Check(cert.Leaf, issuer, Peer{}, now)
	if err != nil {
		return 0, Rule{}, fmt.Errorf("this machine is not valid in its organisation now: %w", err)
	}
	at, _ := memberNamed(st, machine)
	steps, rule, _, err = rules.givesOn(me, Checked{Name: machine, Groups: at.Groups}, service, outside, m.ver, now)
	return steps, rule, err
}

// memberNamed is the machine name of the log st, in place there.
func memberNamed(st *orglog.State, name string) (orglog.Machine, bool) {
	for key, x := range st.Machines {
		if x.Machine == name {
			if at, ok := st.Admits(key); ok {
				return at, true
			}
		}
	}
	return orglog.Machine{}, false
}

// personsOne is the machine of st that who, a person's address, has when
// they have one: a machine that joined by an invite carries the name the
// issuer gave it (nfltr-2), which few know. Else why says what to name:
// one of theirs, or for no person's address one of the organisation's (ten
// at most).
func personsOne(st *orglog.State, who string) (one orglog.Machine, why string) {
	var all, theirs []string
	for key := range st.Machines {
		x, ok := st.Admits(key)
		if !ok {
			continue
		}
		if strings.EqualFold(x.Person, who) {
			one, theirs = x, append(theirs, x.Machine)
		}
		person := x.Person
		if strings.HasPrefix(person, "owner@") && strings.HasSuffix(person, ".internal") {
			person = "the owner"
		}
		all = append(all, x.Machine+" ("+person+")")
	}
	slices.Sort(all)
	slices.Sort(theirs)
	switch {
	case len(theirs) == 1:
		return one, ""
	case len(theirs) > 1:
		return one, fmt.Sprintf("a pass is for one machine, and %s has %d: %s", who, len(theirs), strings.Join(theirs, ", "))
	}
	more := ""
	if n := len(all) - 10; n > 0 {
		all, more = all[:10], fmt.Sprintf(" and %d more", n)
	}
	return one, fmt.Sprintf("%q is no machine of your organisation. Its machines: %s%s", who, strings.Join(all, ", "), more)
}

func (m *Identity) logState() (*orglog.State, error) {
	m.ver.mu.Lock()
	defer m.ver.mu.Unlock()
	if m.ver.log == nil {
		return nil, ErrNoMemberLog
	}
	return m.ver.log.State(), nil
}

// passOrgID is an organisation's id (OrgIDOfKey). A pass names the one it is
// for in its giver's words, and what nfltr says of the pass names it too.
var passOrgID = regexp.MustCompile(`^o-[a-z2-7]{26}$`)

// shown is the pass raw as a person reads it; an error: it is none.
func (m *Identity) shown(raw []byte) (Pass, error) {
	org := PassOrg(raw)
	c, err := readPass(raw, org)
	if err != nil {
		return Pass{}, err
	}
	out, ver := c.out(), m.ver
	if org != m.orgID {
		if !passOrgID.MatchString(org) || out < 0 || c.steps[out].VOrg != m.ver.logOrg() {
			return Pass{}, errPassOrg
		}
		m.mu.Lock()
		ver = m.cross[org].ver
		m.mu.Unlock()
	}
	last := len(c.steps) - 1
	s := c.steps[last]
	p := Pass{ID: s.ID, Service: s.Service, Machine: strings.TrimPrefix(s.Where, KindMachine+":"), For: plainMember(s.Who), Until: s.end(), More: s.More, Steps: last + 1, raw: raw}
	if name, ok := runOf(s.Who); ok {
		p.For, p.Run = name, true
	}
	st, err := m.logState()
	if err != nil {
		return Pass{}, err
	}
	if org != m.orgID {
		p.Org = org
	}
	p.VOrg = s.VOrg
	p.By = termtext.Safe(cmp.Or(PersonOf(c.certs[last]), c.certs[last].Subject.CommonName)) // another organisation's: its word
	p.ByOutside = org != m.orgID
	if by, ok := st.Machines[c.signers[last]]; ok {
		p.ByOutside = false
		p.By = plainMember(m.ver.grantPrincipal(Checked{Name: by.Machine, Person: by.Person}))
	}
	for i, x := range c.steps {
		p.Until, p.More = minTime(p.Until, x.end()), min(p.More, x.More-(last-i))
		p.Revoked = p.Revoked || ver != nil && ver.passRevoked(x.ID, c.signers[:i+1])
	}
	p.More = max(p.More, 0)
	return p, nil
}

// PassOrg is the organisation whose machine the pass raw is for, by its
// first step's word; "" when it is none.
func PassOrg(raw []byte) string {
	var acts []SignedAct
	var s passStep
	if len(raw) > maxPassSize || json.Unmarshal(raw, &acts) != nil || len(acts) == 0 || json.Unmarshal(acts[0].Body, &s) != nil {
		return ""
	}
	return s.OrgID
}

func plainMember(who string) string {
	_, name, _ := strings.Cut(who, ":")
	return name
}

// passRevoked: this machine holds a revoke of step id by one of by, or a
// list that names it.
func (v *Verifier) passRevoked(id string, by []string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.passListed(id, "") || v.grantRevs[id][rootRevoker] || slices.ContainsFunc(by, func(k string) bool { return v.grantRevs[id][k] || v.passListed(id, k) })
}

// lockPasses holds this machine's pass files, against its other processes
// too.
func (m *Identity) lockPasses() (unlock func(), err error) {
	return orgaudit.LockFile(filepath.Join(m.dir, passesLock))
}

// passesIn are the passes of file, oldest first, without those that ended
// more than passKept ago. A line that is no pass of this organisation's
// (it changed its root since) is left out.
func (m *Identity) passesIn(file string, now time.Time) ([]Pass, error) {
	b, err := readOptional(filepath.Join(m.dir, file))
	if err != nil {
		return nil, err
	}
	var out []Pass
	for _, l := range bytes.Split(b, []byte("\n")) {
		if p, err := m.shown(l); len(l) > 0 && err == nil && now.Before(p.Until.Add(passKept)) {
			out = append(out, p)
		}
	}
	return out, nil
}

// keepPasses replaces file with ps. The caller holds lockPasses.
func (m *Identity) keepPasses(file string, ps []Pass) error {
	var b bytes.Buffer
	for _, p := range ps {
		b.Write(p.raw)
		b.WriteByte('\n')
	}
	return writeFile(filepath.Join(m.dir, file), b.Bytes())
}

// GivenPasses are the passes this machine gave, and TakenPasses those it
// took, oldest first: also the ones over for less than a week.
func (m *Identity) GivenPasses(now time.Time) ([]Pass, error) { return m.passesIn(passesGiven, now) }

// TakenPasses: GivenPasses.
func (m *Identity) TakenPasses(now time.Time) ([]Pass, error) { return m.passesIn(passesTaken, now) }

// ReadPassLine is the pass in the line that GivePass or GiveOutside printed.
func ReadPassLine(line string) (raw []byte, err error) {
	b64, ok := strings.CutPrefix(strings.Join(strings.Fields(line), ""), passLinePrefix) // a mail program may have broken the line
	raw, derr := base64.RawURLEncoding.DecodeString(b64)
	if !ok || derr != nil || !json.Valid(raw) { // also one cut short
		return nil, refusal("that is not a whole pass: it starts with %s and is one line; copy it again", passLinePrefix)
	}
	return raw, nil
}

// TakePass takes the line another member's nfltr printed (GivePass) and
// keeps its pass when it is for this machine and still stands: this
// machine's sessions present it from now on. ruled: a rule of the
// organisation lets this machine do all of it already; nothing was kept.
//
// A pass of another organisation's member is kept only when that
// organisation, as this machine holds it (TakeCrossOrg), certified everybody
// who signed it there: the newest pass is the one presented, so one that
// anybody at all signed would hide the one that works.
func (m *Identity) TakePass(line string, now time.Time) (p Pass, ruled bool, err error) {
	if ruled, err = m.takePass(&p, line, false, now); err != nil {
		return Pass{}, false, err
	}
	return p, ruled, nil
}

// TryTake is why TakePass would refuse line now, whatever organisation this
// machine holds; nil when only that is left to check. It keeps nothing.
func (m *Identity) TryTake(line string, now time.Time) error {
	_, err := m.takePass(new(Pass), line, true, now)
	return err
}

// takePass is TakePass into p, or TryTake.
func (m *Identity) takePass(p *Pass, line string, try bool, now time.Time) (ruled bool, err error) {
	raw, err := ReadPassLine(line)
	if err != nil {
		return false, err
	}
	if *p, err = m.shown(raw); err != nil {
		return false, err
	}
	cert, err := m.Certificate()
	if err != nil {
		return false, err
	}
	own, err := orglog.KeyID(cert.Leaf.PublicKey)
	if err != nil {
		return false, err
	}
	st, err := m.logState()
	if err != nil {
		return false, err
	}
	c, err := readPass(raw, cmp.Or(p.Org, m.orgID))
	if err != nil {
		return false, err
	}
	if p.Org != "" && Hosted(cert.Leaf) {
		return false, errHostedOutside
	}
	if last := c.signers[len(c.signers)-1]; !p.ByOutside && !st.Knew(last) { // By is its own word, and no colleague's
		return false, fmt.Errorf("%w (whoever gave it)", errPassMember)
	}
	by := p.Giver()
	switch last := c.steps[len(c.steps)-1]; {
	case last.Key != own:
		where := "another machine"
		if to, ok := st.Machines[last.Key]; ok {
			where = to.Machine
		}
		return false, refusal("this pass works on %s only, and this is %s: take it there, or ask %s for one for this machine", where, cert.Leaf.Subject.CommonName, by)
	case p.Revoked:
		return false, refusal("this pass was ended before its time. Ask %s for another", by)
	case !now.Before(p.Until):
		return false, refusal("%s's pass for %s ended %s. Ask %s for another", by, p.Target(), p.Until.Local().Format(passTime), by)
	}
	for i, k := range c.signers {
		if _, ok := st.Admits(k); !ok && (p.Org == "" || i > c.out()) { // another organisation's people are its machine's to check
			return false, fmt.Errorf("%w (whoever gave it)", errPassMember)
		}
	}
	if try { // TryTake
		return false, nil
	}
	if p.Org != "" {
		if err := m.crossSigned(p, c); err != nil {
			return false, err
		}
	}
	if steps, _, err := m.ownRule(st, cert, p.Service, p.Machine, false, now); p.Org == "" && err == nil && (steps > 0 || p.More == 0) {
		return true, nil
	}
	unlock, err := m.lockPasses()
	if err != nil {
		return false, err
	}
	defer unlock()
	taken, err := m.passesIn(passesTaken, now)
	if err != nil || slices.ContainsFunc(taken, func(q Pass) bool { return bytes.Equal(q.raw, raw) }) {
		return false, err // taken before
	}
	return false, m.keepPasses(passesTaken, append(taken, *p))
}

// crossSigned is why c, the chain of p, is not of organisation p.Org's
// members: somebody who signed a step up to the one out of it has no
// certificate of that organisation, by the root and the list this machine
// holds of it. One that has ended since is no matter (passPlace): the
// machine that serves decides, and knows more of them.
func (m *Identity) crossSigned(p *Pass, c pass) error {
	m.mu.Lock()
	ver := m.cross[p.Org].ver
	m.mu.Unlock()
	if ver == nil {
		return fmt.Errorf("this machine holds no root of organisation %s, whose pass this is", termtext.Quote(p.Org))
	}
	for _, x := range c.certs[:c.out()+1] {
		if Hosted(x) {
			return refusal("the relay renewed the certificate of whoever gave this pass while organisation %s's issuer was off, and no other organisation can check such a one. Ask %s to run nfltr up there and to pass it on again", p.Org, p.Giver())
		}
		if err := ver.certified(x); err != nil {
			return refusal("nobody of organisation %s gave this pass (%v): ask whoever sent it for a new one, by phone", p.Org, err)
		}
	}
	return nil
}

// certified is why v's organisation did not certify c, a member's certificate
// that may have ended, or no longer stands by it.
func (v *Verifier) certified(c *x509.Certificate) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, err := v.verify(c, v.issuerFor(c, nil), "", c.NotAfter.Add(-time.Second)); err != nil {
		return err
	}
	for _, l := range v.crls {
		if l.revoked[c.SerialNumber.String()] {
			return errors.New("its organisation revoked the certificate")
		}
	}
	return nil
}

// passFor is the pass this machine presents to service on machine of
// organisation org ("": its own) at now:
// the newest it took that stands, or a command's own. ok false: none.
func (m *Identity) passFor(org, service, machine string, now time.Time) (p Pass, ok bool) {
	if m.run != nil {
		p = m.run.pass
		return p, org == "" && p.Service == service && p.Machine == machine
	}
	taken, _ := m.passesIn(passesTaken, now) // unreadable: none, and the server refuses
	for _, q := range taken {
		if q.Org == org && q.Service == service && q.Machine == machine && !q.Over(now) {
			p, ok = q, true
		}
	}
	return p, ok
}

// PassCertificate is the client certificate of a session to service on the
// machine named machine that stands on a pass this machine holds, the pass
// after its own chain (AdmitClient), and that pass's id; nil: it holds none,
// or a rule or a grant serves (ClientCertificate), which a machine from
// before passes takes too. Such a session names its service with the mark of
// a pass (agent.PassALPN).
func (m *Identity) PassCertificate(service, machine string) (*tls.Certificate, string) {
	now := time.Now()
	p, ok := m.passFor("", service, machine, now)
	cert, err := m.Certificate()
	if !ok || err != nil || cert == nil || cert.Leaf == nil {
		return nil, ""
	}
	if m.run == nil {
		where := KindMachine + ":" + machine
		if m.ruled(cert, service, machine, now) || m.grantFor(cert.Leaf, service, where, now) != nil || m.directGrantFor(cert, m.ver, m.orgID, service, where, now) != nil {
			return nil, ""
		}
	}
	return withPass(cert, m.orgID, p)
}

// CrossPassCertificate is PassCertificate for a session to machine where of
// organisation org, another than this machine's (agent.VendorPassALPN); nil:
// this machine holds no pass there, or a grant serves (CrossClientTLS).
func (m *Identity) CrossPassCertificate(org, service, where string) (*tls.Certificate, string) {
	now := time.Now()
	p, ok := m.passFor(org, service, where, now)
	cert, err := m.Certificate()
	if !ok || err != nil || cert == nil || cert.Leaf == nil {
		return nil, ""
	}
	m.mu.Lock()
	co := m.cross[org]
	m.mu.Unlock()
	if co.issuer != nil && m.crossGrant(co, cert, org, where, service, now) != nil {
		return nil, ""
	}
	return withPass(cert, org, p)
}

// withPass is cert with the certificate that carries p, a pass of
// organisation org, after it, and p's id.
func withPass(cert *tls.Certificate, org string, p Pass) (*tls.Certificate, string) {
	key, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, ""
	}
	c, err := passCarrier(org, p.ID, cert.Leaf, key, p.raw)
	if err != nil {
		return nil, ""
	}
	with := *cert
	with.Certificate = append(slices.Clip(cert.Certificate), c)
	return &with, p.ID
}

// ruled: a rule lets this machine use the service, by the newest status it
// took.
func (m *Identity) ruled(cert *tls.Certificate, service, machine string, now time.Time) bool {
	st, err := m.logState()
	if err != nil {
		return false
	}
	_, _, err = m.ownRule(st, cert, service, machine, false, now)
	return err == nil
}

// passCarrier is the certificate leaf's key signs to carry the pass raw,
// whose last step is id (passOf). Its own dates say nothing: the steps' do.
func passCarrier(orgID, id string, leaf *x509.Certificate, key crypto.Signer, raw []byte) ([]byte, error) {
	tmpl := &x509.Certificate{SerialNumber: PassSerial(orgID, id, ""), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, URIs: []*url.URL{passURI(orgID, id, raw)}}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, leaf.PublicKey, key)
}

// PassWord is what this machine's passes say of a refused or ended session
// to service on machine, for the person: who gave it and what to do now. id
// is the pass that session presented (PassCertificate). With none, it says
// how the last pass it had ended; "" when it had none, or a rule (CrossPassWord:
// a grant) lets this machine in.
func (m *Identity) PassWord(id, service, machine string, now time.Time) string {
	return m.passWord("", id, service, machine, now)
}

// CrossPassWord is PassWord for a machine of organisation org, another than
// this machine's.
func (m *Identity) CrossPassWord(org, id, service, machine string, now time.Time) string {
	return m.passWord(org, id, service, machine, now)
}

func (m *Identity) passWord(org, id, service, machine string, now time.Time) string {
	if m.run != nil {
		if p := m.run.pass; !now.Before(p.Until) {
			return fmt.Sprintf("The access of %s to %s ended %s.", p.For, p.Target(), p.Until.Local().Format(passTime))
		}
		return ""
	}
	if cert, err := m.Certificate(); org == "" && id == "" && (err != nil || m.ruled(cert, service, machine, now)) {
		return ""
	}
	if org != "" && id == "" {
		m.mu.Lock()
		co := m.cross[org]
		m.mu.Unlock()
		if cert, err := m.Certificate(); err == nil && co.ver != nil && m.crossGrant(co, cert, org, machine, service, now) != nil {
			return ""
		}
	}
	taken, _ := m.passesIn(passesTaken, now)
	word := ""
	for _, p := range taken {
		if p.Org != org || p.Service != service || p.Machine != machine || p.ID != id && (id != "" || !p.Over(now)) {
			continue
		}
		by := p.Giver()
		switch {
		case p.Revoked:
			word = fmt.Sprintf("%s's pass for %s was ended before its time. Ask %s for another.", by, p.Target(), by) // by its giver, one above, or an admin
		case !now.Before(p.Until):
			word = fmt.Sprintf("%s's pass for %s ended %s. Ask %s for another.", by, p.Target(), p.Until.Local().Format(passTime), by)
		default:
			word = fmt.Sprintf("You use %s on a pass from %s: they may have ended it, or lost the access themselves. Ask %s.", p.Target(), by, by)
		}
	}
	return word
}

// RevokePass revokes the pass id (or the one pass its start names) that
// this machine gave, or a step below one it signed: it signs the revoke,
// keeps it, and has publish put every revoke of its key that still matters
// in its revoke mailbox. Several processes of a machine do it at once: the
// lock is held from the keeping to the end of publish, so what one says it
// published stays (spec/passon/PassRevokes.tla no-lock, own-not-kept).
// The act returned is the same revoke with the pass beside it, for the issuer's
// list: a machine that never reads the mailbox reads that. A pass that is
// over needs none (nil).
func (m *Identity) RevokePass(ctx context.Context, id string, now time.Time, publish func(context.Context, RevokeMessage) error) (p Pass, forIssuer *SignedAct, err error) {
	unlock, err := m.lockPasses()
	if err != nil {
		return Pass{}, nil, err
	}
	defer unlock()
	given, err := m.passesIn(passesGiven, now)
	if err != nil {
		return Pass{}, nil, err
	}
	var named []Pass
	for _, g := range given {
		if g.ID == id {
			named = []Pass{g}
			break
		}
		if strings.HasPrefix(g.ID, id) {
			named = append(named, g)
		}
	}
	switch {
	case len(named) == 0:
		return Pass{}, nil, ErrNoSuchPass
	case len(named) > 1:
		return Pass{}, nil, refusal("%s names %d passes you gave: write more of it (nfltr access lists them)", id, len(named))
	}
	p = named[0]
	if !now.Before(p.Until) {
		return p, nil, nil
	}
	act := GrantAct{OrgID: m.orgID, Act: GrantRevokeAct, ID: p.ID, Until: p.Until.UTC()}
	if p.Org != "" { // that organisation's issuer lists it; its machines read no mailbox of this one's
		rec, ok := m.ver.logRecord()
		if !ok {
			return p, nil, ErrNoMemberLog
		}
		act.OrgID, act.VOrg, act.Genesis = p.Org, p.VOrg, string(rec.Genesis)
		sa, _, _, err := m.signAct(act, now)
		sa.Req = p.raw
		return p, &sa, err
	}
	sa, raw, key, err := m.signAct(act, now)
	if err != nil {
		return p, nil, err
	}
	if _, err := m.Reload(now); err != nil { // the revokes other processes kept since
		return p, nil, err
	}
	if !m.ver.holdsRevoke(p.ID, key) {
		if err := appendRevokes(m.dir, append(bytes.Clone(raw), '\n')); err != nil {
			return p, nil, fmt.Errorf("this machine kept no revoke, so none was sent: %w", err)
		}
		if _, err := m.ver.grantRevoke(raw, true, true); err != nil {
			return p, nil, err
		}
		m.ver.dropOver(m.dir) // a machine whose commands each end their pass takes no other's revokes
	}
	if err := publish(ctx, m.RevokesBy(key)); err != nil {
		return p, nil, err
	}
	sa.Req = p.raw
	p.Revoked = true
	return p, &sa, nil
}

// ForgetGiven drops the pass id from those this machine gave: one of another
// organisation's service, once that organisation's issuer lists it as
// revoked, of which this machine keeps no other record; and one for another
// organisation's machine that this one's issuer refused to list.
func (m *Identity) ForgetGiven(id string, now time.Time) error {
	unlock, err := m.lockPasses()
	if err != nil {
		return err
	}
	defer unlock()
	given, err := m.passesIn(passesGiven, now)
	if err != nil {
		return err
	}
	var rest []Pass
	for _, p := range given {
		if p.ID != id {
			rest = append(rest, p)
		}
	}
	return m.keepPasses(passesGiven, rest)
}

// ErrNoSuchPass: this machine gave no pass of that name.
var ErrNoSuchPass = errors.New("this machine gave no such pass (nfltr access lists them)")

// revokeActLife is how long an issuer takes a revoke for, the longest it
// takes an act for (orgpki.OrderLife); members keep it until the pass's end.
const revokeActLife = 24 * time.Hour

// signAct signs a with this machine's key: an issuer takes it for
// revokeActLife. Nobody needs to keep a signed revoke.
func (m *Identity) signAct(a GrantAct, now time.Time) (sa SignedAct, raw []byte, key string, err error) {
	cert, err := m.Certificate()
	if err != nil {
		return SignedAct{}, nil, "", err
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return SignedAct{}, nil, "", errors.New("this machine's organisation key cannot sign")
	}
	a.NotAfter = now.Add(revokeActLife).UTC().Truncate(time.Second)
	body, err := json.Marshal(a)
	if err != nil {
		return SignedAct{}, nil, "", err
	}
	sig, err := crypto.SignMessage(signer, rand.Reader, append([]byte(GrantActPrefix), body...), signOpts(signer))
	if err != nil {
		return SignedAct{}, nil, "", err
	}
	sa = SignedAct{Body: body, Sig: sig, Cert: cert.Certificate[0]}
	if raw, err = json.Marshal(sa); err != nil {
		return SignedAct{}, nil, "", err
	}
	key, err = orglog.KeyID(cert.Leaf.PublicKey)
	return sa, raw, key, err
}

func (v *Verifier) holdsRevoke(id, key string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.grantRevs[id][key]
}

// RevokablePass is what an issuer reads of a pass's revoke, by the chain the
// revoke carries (RevokePass gives it): when the step id ends, and the
// keys that may end it, its signer's and those above. The chain's
// signatures and links are checked, nothing else.
func RevokablePass(chain []byte, orgID, id string) (until time.Time, by []string, err error) {
	c, err := readPass(chain, orgID)
	if err != nil {
		return time.Time{}, nil, err
	}
	for i, s := range c.steps {
		if s.ID == id {
			return s.end(), c.signers[:i+1], nil
		}
	}
	return time.Time{}, nil, errPassForm
}

// IsPassID reports whether id is a pass's.
func IsPassID(id string) bool { return passID.MatchString(id) }

// HasPasses reports whether dir, a machine's, holds passes given or taken.
func HasPasses(dir string) bool {
	return slices.ContainsFunc([]string{passesGiven, passesTaken}, func(f string) bool {
		fi, err := os.Stat(filepath.Join(dir, f))
		return err == nil && fi.Size() > 0
	})
}
