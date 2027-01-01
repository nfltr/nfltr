// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// A code made on any member machine, wherever the organisation's issuer
// runs: the machine's organisation key signs the code
// entry on the head of the member log the issuer published, and the
// issuer, reached through the relay's mailboxes, appends it by
// compare-and-set (orgenrol.Append). The log decides who may: the root,
// an admin, or a machine of the code's person within its own groups
// (relay client/orglog OpCode; spec/rootheld MemberLog.tla Invite,
// AdmitOnlyLogged, RevokedDelegateRefused, OneShotOnce). The relay carries
// and cannot grant; the issuer holds nothing the code needs.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// issuerTries: how many times a command asks the organisation's issuer
// before it says the issuer is unreachable.
const issuerTries = 3

// orgLink is a member machine's way to the organisation's issuer over the
// relay: the member log it published, pinned to the root, and this
// machine's key in it.
type orgLink struct {
	m    *orgmachine.Machine
	mb   orgenrol.Mailbox
	l    *orglog.Log
	root *x509.Certificate
	id   string             // this machine's key id
	key  ed25519.PrivateKey // its organisation key
	wait time.Duration
}

// linkOf reads the member log the issuer published for member machine m:
// its head is what an entry is signed on.
func linkOf(e env, m *orgmachine.Machine) (*orgLink, error) {
	root, err := m.Root()
	if err != nil {
		return nil, err
	}
	cert, key := m.Current()
	id, err := orglog.KeyID(cert.PublicKey)
	if err != nil {
		return nil, err
	}
	mb, err := e.mailbox()
	if err != nil {
		return nil, err
	}
	o := &orgLink{m: m, mb: transportcli.DeclareOrg(mb, mailboxclient.ShareMember), root: root, id: id, key: key, wait: e.issuerWait}
	if o.wait <= 0 {
		o.wait = orgenrol.AnswerWait
	}
	for try := 1; o.l == nil; try++ {
		ctx, cancel := context.WithTimeout(context.Background(), o.wait/issuerTries+time.Second)
		o.l, err = orgenrol.ReadLog(ctx, o.mb, m.OrgID(), root.PublicKey, o.wait/issuerTries)
		cancel()
		if down := relayDown(err); o.l == nil && down != nil {
			return nil, down
		}
		if o.l == nil && try == issuerTries {
			return nil, unreachable(err, o.wait)
		}
	}
	mergeHeld(o.l, m)
	ownIssuer(e.dir, m.OrgID(), func(iss *orgpki.Issuer) {
		_ = o.l.Merge(iss.MemberLog()...) // as mergeHeld: a line refused is not taken
	})
	if _, ok := o.l.State().Admits(id); !ok {
		return nil, notAdmitted("the organisation's member log does not admit this machine: " + machinecli.OrgWayBack(memberDir(e)))
	}
	return o, nil
}

// notAdmitted is linkOf's error on a machine the member log no longer admits.
type notAdmitted string

func (e notAdmitted) Error() string { return string(e) }

// mergeHeld merges into l, the log the issuer published, the member log
// m holds (orgmachine.LogFile, the one its join was answered with). The
// issuer publishes its log on the round after an answer, and nfltr org
// init stops its own issuer at the join's answer, so right after init
// the published log can end before this machine's entry
// (TestMachinesAddRightAfterInit). l checks each entry under its root as
// it checks the published ones: one that is not valid there admits
// nothing, and a line of another organisation is not taken.
func mergeHeld(l *orglog.Log, m *orgmachine.Machine) {
	held, err := os.ReadFile(filepath.Join(m.Dir(), orgmachine.LogFile)) // #nosec G304 -- this machine's own organisation directory
	if err != nil {
		return // none held: the published log alone
	}
	var lines [][]byte
	for _, ln := range bytes.Split(held, []byte("\n")) {
		if len(bytes.TrimSpace(ln)) > 0 {
			lines = append(lines, ln)
		}
	}
	_ = l.Merge(lines...) // a line it refuses is not taken; the rest are
}

// ownIssuer calls f with the issuer of organisation org when this machine
// holds it (dir), under its directory's lock. What it holds is newer than
// what the relay holds of it: nfltr org init makes this machine an admin of
// the member log, and nfltr org issuer renew installs a certificate, before
// the issuer's service publishes either. Read from the relay alone, nfltr
// machines add right after both told the owner to ask an admin,
// "its owner".
func ownIssuer(dir, org string, f func(*orgpki.Issuer)) {
	if !orgissuer.Exists(dir) {
		return
	}
	s, err := orgissuer.Lock(dir)
	if err != nil {
		return
	}
	defer s.Unlock()
	if iss, err := s.Open(); err == nil && iss.OrgID() == org {
		f(iss)
	}
}

// append signs op over body on the log's head and has the issuer append
// it, asking again while it does not answer.
func (o *orgLink) append(op string, body any, now time.Time) error {
	return o.appendAs(o.key, op, body, now)
}

// appendAs is append with the entry signed by key.
func (o *orgLink) appendAs(key ed25519.PrivateKey, op string, body any, now time.Time) error {
	org := orgpki.LogID(o.l)
	return o.appendSigned(func(prev string, n uint64) ([]byte, error) {
		return orgpki.SignLogEntry(key, org, prev, n, op, body, now)
	})
}

// appendSigned is append of the entry sign makes on o.l's head, called again
// on each newer one; its refusal (errNotOnThisHead) ends the append.
func (o *orgLink) appendSigned(sign func(prev string, n uint64) ([]byte, error)) error {
	for try := 1; ; try++ {
		ctx, cancel := context.WithTimeout(context.Background(), o.wait/issuerTries+time.Second)
		err := orgenrol.Append(ctx, o.mb, o.m.OrgID(), o.l, sign, o.wait/issuerTries)
		cancel()
		switch {
		case err == nil, errors.Is(err, orgenrol.ErrIssuerRefused), errors.Is(err, orglog.ErrStale), errors.Is(err, errNotOnThisHead):
			return err
		case relayDown(err) != nil:
			return relayDown(err)
		case try == issuerTries:
			return unreachable(err, o.wait)
		}
	}
}

// remoteCode is the join bundle of the code ask names, signed by member
// machine m for its person and appended by the organisation's issuer over
// the relay, and the scope as it was signed. A scope outside what m's own
// entry holds is refused before anything is signed (outside).
func remoteCode(e env, m *orgmachine.Machine, ask CodeAsk, now time.Time) (string, CodeMade, error) {
	name := ask.Name
	o, err := linkOf(e, m)
	if err != nil {
		return "", CodeMade{}, err
	}
	st := o.l.State()
	for _, lm := range st.Machines {
		if lm.Machine == name {
			return "", CodeMade{}, fmt.Errorf("%w: %s is in the organisation already: a machine joins again under a new name, nfltr machines add %s-2 (a revoked name is never certified again)", orgpki.ErrRefused, name, name)
		}
	}
	me, _ := st.Admits(o.id)
	if err := o.checkRoom(me.Person, now); err != nil {
		return "", CodeMade{}, err
	}
	_, admin := st.Admins[o.id]
	groups, err := codeGroups(name, splitList(ask.Groups), o.issuing(e, now), me.Groups, admin)
	if err != nil {
		return "", CodeMade{}, err
	}
	body := ask.scope(me.Person, groups)
	if err := outside(st, m.OrgID(), o.id, ask, body); err != nil {
		return "", CodeMade{}, err
	}
	made := ask.made(groups)
	if ask.Confirm != nil {
		if err := ask.Confirm(made); err != nil {
			return "", CodeMade{}, err
		}
	}
	pub, code, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", CodeMade{}, err
	}
	if body.Key, err = orglog.EncodeKey(pub); err != nil {
		return "", CodeMade{}, err
	}
	body.Expires = now.Add(ask.ttl()).UTC().Format(time.RFC3339)
	if err := o.append(orglog.OpCode, body, now); err != nil {
		return "", CodeMade{}, fmt.Errorf("the code for %s: %w", name, err)
	}
	if kid, err := orglog.KeyID(pub); err == nil {
		if c, ok := o.l.State().Code(kid); ok {
			made.ID = shortID(c.ID)
		}
	}
	rec := m.Verifier().Recovery() // the member log's: recovery.pem may be one replaced since
	return fmt.Sprintf("root %s\nrecovery %s\ntoken %s\n", orgid.Fingerprint(o.root), orgid.Fingerprint(rec), formatCode(m.OrgID(), code, name)), made, nil
}

// issuing is the groups the organisation's issuer issues now, as this
// machine can know them: those of the newest issuer certificate among the
// one of its own chain (the issuer of this machine's last renewal, up to
// half a machine certificate's life ago), the issuer's own when this
// machine holds it, and the one the issuer published with its CRL
// (checked under the root, orgenrol.PublishedIssuer). After nfltr org
// issuer renew --groups the chain's alone refused a code in a new group
// until this machine's certificate renewed, hours later. None known: nil
// (codeGroups checks nothing then; the issuer decides at the join).
func (o *orgLink) issuing(e env, now time.Time) []string {
	newest := o.m.Issuer()
	take := func(c *x509.Certificate) {
		if c != nil && (newest == nil || c.NotAfter.After(newest.NotAfter)) {
			newest = c
		}
	}
	ownIssuer(e.dir, o.m.OrgID(), func(iss *orgpki.Issuer) { take(iss.Cert()) }) // what a renewal here just installed
	ctx, cancel := context.WithTimeout(context.Background(), o.wait/issuerTries+time.Second)
	defer cancel()
	if c, err := orgenrol.PublishedIssuer(ctx, o.mb, o.root, now); err == nil {
		take(c)
	}
	if newest == nil {
		return nil
	}
	return newest.Subject.OrganizationalUnit
}

// codeGroups is the groups of a code for machine name: asked, or with
// none group all when the issuer issues it and the signing machine may hand
// it on (every: any group, as an admin's; else those it is in), else the
// groups of mine (the signing machine's) it issues. A group outside issuing, the issuer's
// certificate's (none known: no check), is refused before anything is
// made: the issuer would refuse the new machine's join with it, after
// the machine enrolled at the relay (found on a Windows laptop 2026-12-13).
func codeGroups(name string, asked, issuing, mine []string, every bool) ([]string, error) {
	def := []string{defaultGroup}
	if known := len(issuing) > 0; known && !slices.Contains(issuing, defaultGroup) || !every && !slices.Contains(mine, defaultGroup) {
		def = slices.DeleteFunc(slices.Clone(mine), func(g string) bool { return known && !slices.Contains(issuing, g) })
		slices.Sort(def)
	}
	gs := slices.Clone(asked)
	if len(gs) == 0 {
		gs = def
	}
	if len(issuing) == 0 {
		return gs, nil
	}
	if len(def) == 0 {
		def = issuing[:1]
	}
	if len(gs) == 0 {
		return nil, fmt.Errorf("%w: the organisation's issuer issues groups %v, and this machine is in none of them; name one: nfltr machines add %s --group %s (nothing was made)", orgpki.ErrRefused, issuing, name, strings.Join(def, ","))
	}
	if out := slices.DeleteFunc(slices.Clone(gs), func(g string) bool { return slices.Contains(issuing, g) }); len(out) > 0 {
		return nil, fmt.Errorf("%w: groups %v are outside the issuer's groups %v, so the new machine's join would be refused; name those it issues: nfltr machines add %s --group %s, or have the issuer issue them first, on its machine: nfltr org issuer renew --groups %s (nothing was made)", orgpki.ErrRefused, out, issuing, name, strings.Join(def, ","), strings.Join(slices.Concat(issuing, out), ","))
	}
	return gs, nil
}

// remoteRemove removes every key of machine name from the member log,
// signed by member machine m, appended by the issuer over the relay,
// which revokes its certificate as it appends (orgpki applyLogged). It
// returns false when the log holds no machine of that name, with
// AlreadyRevoked when it removed one before. A removal whose answer did
// not come is taken when the log the issuer publishes has it.
func remoteRemove(e env, m *orgmachine.Machine, name string, now time.Time) (bool, error) {
	o, err := linkOf(e, m)
	if err != nil {
		return false, err
	}
	removed := false
	for k, lm := range o.l.State().Machines {
		if lm.Machine != name {
			continue
		}
		if err := mayRemove(o.l.State(), m.OrgID(), o.id, lm); err != nil {
			return removed, err
		}
		if err := o.append(orglog.OpMachineRemove, orglog.MachineRemove{Key: k}, now); err != nil && !o.removed(k) {
			return removed, fmt.Errorf("the removal of %s: %w", name, err)
		}
		removed = true
	}
	if !removed && wasMachine(o.l, name) {
		crl, _, _ := publishedCRL(e, o.root, now)
		return false, AlreadyRevoked{Name: name, CRL: crl}
	}
	return removed, nil
}

// removed reports whether the member log the issuer publishes removed key
// k: the issuer appended the removal and its answer was lost or late
// (each ask waits for its own answer only).
func (o *orgLink) removed(k string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), o.wait/issuerTries+time.Second)
	defer cancel()
	l, err := orgenrol.ReadLog(ctx, o.mb, o.m.OrgID(), o.root.PublicKey, o.wait/issuerTries)
	if err != nil || l == nil || !l.State().Removed[k] {
		return false
	}
	o.l = l
	return true
}

// wasMachine reports whether l ever added a machine named name.
func wasMachine(l *orglog.Log, name string) bool {
	return slices.ContainsFunc(l.Chain(), func(line []byte) bool {
		var b struct {
			Machine string `json:"machine"`
		}
		e, err := orglog.Parse(line)
		return err == nil && (e.Op == orglog.OpMachineAdd || e.Op == orglog.OpJoin || e.Op == orglog.OpRedeem) &&
			json.Unmarshal(e.Body, &b) == nil && b.Machine == name
	})
}

// AlreadyRevoked: the member log removed machine Name before; CRL is the
// published CRL's number (0: not read).
type AlreadyRevoked struct {
	Name string
	CRL  int64
}

func (a AlreadyRevoked) Error() string {
	crl := ""
	if a.CRL > 0 {
		crl = fmt.Sprintf(" (CRL #%d)", a.CRL)
	}
	return fmt.Sprintf("%s is already revoked in the organisation%s; nothing to do", a.Name, crl)
}

// mayRemove refuses, before anything is signed, a removal of machine lm
// the log would refuse this machine (orglog State.CheckRemove): only the
// root, an admin, or a machine of the same person whose own entry names
// manage-own or admin.
func mayRemove(st *orglog.State, org, id string, lm orglog.Machine) error {
	if st.CheckRemove(id, lm.Key) == nil {
		return nil
	}
	if me := st.Machines[id]; me.Person == lm.Person {
		return fmt.Errorf("this machine revokes no other machine: %s (it may: %s): run nfltr machines revoke %s on another machine of yours that may, or %w; nothing was changed",
			namesNo(me, orglog.MayManageOwn), mayText(me.May), lm.Machine, askAdmin(st, org, ""))
	}
	return askAdmin(st, org, "only an admin revokes "+lm.Machine+", a machine of "+lm.Person)
}

// askAdmin is the refusal what, naming the organisation's admins ("": the
// words that name them alone, for a refusal's next step).
func askAdmin(st *orglog.State, org, what string) error {
	var admins []string
	for _, a := range st.Admins {
		if !slices.Contains(admins, a.Person) {
			admins = append(admins, a.Person)
		}
	}
	slices.Sort(admins)
	who := "its owner"
	if len(admins) > 0 {
		who = strings.Join(admins, ", ")
	}
	if what != "" {
		what += ": "
	}
	return fmt.Errorf("%sask an admin of %s: %s", what, org, who)
}

// unreachable is what a command says when the organisation's issuer did
// not answer: never where it runs.
func unreachable(err error, wait time.Duration) error {
	if err == nil {
		err = errors.New("no member log published")
	}
	return fmt.Errorf("the organisation's issuer is unreachable (asked %d times in %s: %w); nothing was added, try again later", issuerTries, wait, err)
}

// relayDown is what a command says when the relay itself refused the
// connection or its name does not resolve (not the issuer behind it): the
// relay, and nfltr status; nil for any other error.
func relayDown(err error) error {
	if !errors.Is(err, syscall.ECONNREFUSED) && !errors.As(err, new(*net.DNSError)) {
		return nil
	}
	r, _ := cliconfig.ResolveRelay(os.Getenv)
	return fmt.Errorf("%w; nothing was changed", cliutil.RelayUnreachable(err, r.Server))
}

// logOp is one entry the root signs into the member log.
type logOp struct {
	op   string
	body any
}

// roleOps are the member log's entries that make the person's machines
// follow role (a machine does
// admin tasks exactly when its person is an admin or the owner): a
// delegation of each machine not yet an admin for admin (a key once
// undelegated is never one again: orglog), an undelegation of each admin
// key for member. added is each machine's key as the entry that added it
// carries it, by that entry's id (addedKeys).
func roleOps(st *orglog.State, added map[string]string, person, role string) []logOp {
	var ops []logOp
	if role == orgpki.RoleMember {
		for _, k := range slices.Sorted(maps.Keys(st.Admins)) {
			if st.Admins[k].Person == person {
				ops = append(ops, logOp{orglog.OpUndelegate, orglog.Undelegate{Key: k}})
			}
		}
		return ops
	}
	for _, k := range slices.Sorted(maps.Keys(st.Machines)) {
		m := st.Machines[k]
		if _, admin := st.Admins[k]; m.Person == person && !admin && !st.Undelegated[k] {
			ops = append(ops, logOp{orglog.OpDelegate, orglog.Delegate{Key: added[m.Entry], Person: person, Machine: m.Machine}})
		}
	}
	return ops
}

// addedKeys is the key each entry of l's chain adds (machine-add, join,
// redeem), by the entry's id.
func addedKeys(l *orglog.Log) map[string]string {
	keys := map[string]string{}
	for _, line := range l.Chain() {
		e, err := orglog.Parse(line)
		if err != nil || (e.Op != orglog.OpMachineAdd && e.Op != orglog.OpJoin && e.Op != orglog.OpRedeem) {
			continue
		}
		var b struct {
			Key string `json:"key"`
		}
		if json.Unmarshal(e.Body, &b) == nil {
			keys[e.ID()] = b.Key
		}
	}
	return keys
}
