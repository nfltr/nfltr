// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// What a join code names (relay spec/codescope): nfltr machines add asks
// for a scope, the member log's own rule says before anything is signed
// whether this machine may hand it on (orglog State.CheckCode), nfltr
// join shows the signed scope before the code's key signs, nfltr machines
// codes lists the open codes and nfltr machines cancel ends one by its id
// with a code-cancel entry.

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
	"github.com/nfltr/nfltr/relaycore/core/identity"
)

// CodeAsk is what nfltr machines add asks a code to name: Name the one
// machine name (or a prefix ending in *), Groups its groups (comma
// separated; "": the default), May the powers it hands on (none: the
// machine has no admin powers), Uses the machines it enrols
// (0: one) and TTL its life (0: JoinBundleTTL). Confirm, when set, is
// asked after the scope was found inside this machine's own authority and
// before anything is signed; its error makes nothing.
type CodeAsk struct {
	Name    string
	Groups  string
	May     []string
	Uses    int
	TTL     time.Duration
	Confirm func(CodeMade) error
}

// CodeMade is the scope of a code as it is signed.
type CodeMade struct {
	ID     string // the code entry's id ("" before it is signed)
	Name   string
	Groups []string
	May    []string
	Uses   int
	TTL    time.Duration
}

// Wide reports whether the code enrols more than the one machine it names.
func (c CodeMade) Wide() bool { return c.Uses > 1 || strings.HasSuffix(c.Name, "*") }

// ErrNotConfirmed: the person said no to a code's scope; nothing was made.
var ErrNotConfirmed = errors.New("not confirmed: nothing was made")

// uses is the machines a asks for.
func (a CodeAsk) uses() int { return max(a.Uses, 1) }

func (a CodeAsk) ttl() time.Duration {
	if a.TTL <= 0 {
		return JoinBundleTTL
	}
	return a.TTL
}

// check refuses an ask the member log would refuse whoever signs it: a
// name that is none, a power there is none of, a count or a life outside
// the log's bounds. Each refusal names the command that works.
func (a CodeAsk) check() error {
	prefix, wild := strings.CutSuffix(a.Name, "*")
	if probe := prefix + map[bool]string{true: "x"}[wild]; !identity.ValidMachineName(probe) {
		return fmt.Errorf("%q is no machine name (1-63 lower-case letters, digits and '-'; a final * lets a machine take any name that begins so): nfltr machines add NAME; nothing was made", a.Name)
	}
	for i, p := range a.May {
		if !slices.Contains(orglog.Powers(), p) || slices.Contains(a.May[:i], p) {
			return fmt.Errorf("--may %s: a machine may %s, each once: nfltr machines add %s --may %s; nothing was made", p, strings.Join(orglog.Powers(), ", "), a.Name, orglog.MayAdmin)
		}
	}
	if a.Uses < 0 || a.Uses > orglog.MaxCodeUses {
		return fmt.Errorf("--uses %d: a code enrols 1 to %d machines: nfltr machines add %s --uses %d; nothing was made", a.Uses, orglog.MaxCodeUses, a.Name, orglog.MaxCodeUses)
	}
	if a.TTL < 0 || a.TTL > orglog.MaxCodeLife {
		return fmt.Errorf("--ttl %s: a code lasts at most %d days: nfltr machines add %s --ttl %s; nothing was made", a.TTL, int(orglog.MaxCodeLife/(24*time.Hour)), a.Name, orglog.MaxCodeLife)
	}
	return nil
}

// scope is the code body a asks for person in groups (its key and end
// are the signer's to add).
func (a CodeAsk) scope(person string, groups []string) orglog.Code {
	c := orglog.Code{Person: person, Names: []string{a.Name}, Groups: slices.Clone(groups), May: slices.Clone(a.May)}
	if a.uses() > 1 {
		c.Uses = a.uses()
	}
	return c
}

func (a CodeAsk) made(groups []string) CodeMade {
	return CodeMade{Name: a.Name, Groups: groups, May: slices.Clone(a.May), Uses: a.uses(), TTL: a.ttl()}
}

// outside refuses, before anything is signed, a scope the member log
// would refuse the key id (this machine's): it names the group or the
// power this machine does not hold itself, the command that works and the
// admins of organisation org to ask.
// The rule is the log's own (orglog State.CheckCode), asked a part at a
// time to find the part outside.
func outside(st *orglog.State, org, id string, a CodeAsk, c orglog.Code) error {
	if st.CheckCode(id, c) == nil {
		return nil
	}
	me, admins := st.Machines[id], askAdmin(st, org, "")
	if _, admin := st.Admins[id]; !admin && !me.Can(orglog.MayEnrol) {
		return fmt.Errorf("this machine adds no machine: %s: run it on a machine that may; %s; or %w; nothing was made", namesNo(me, orglog.MayEnrol), joinAgain(st, me.Machine), admins)
	}
	bare := orglog.Code{Person: c.Person, Names: c.Names, Uses: c.Uses}
	for _, g := range c.Groups {
		one := bare
		if one.Groups = []string{g}; st.CheckCode(id, one) != nil {
			return fmt.Errorf("this machine is not in group %s itself (its groups: %s), and a code hands on at most what its maker holds: nfltr machines add %s --group %s, or %w; nothing was made", g, strings.Join(me.Groups, ","), a.Name, strings.Join(me.Groups, ","), admins)
		}
	}
	for _, p := range c.May {
		one := bare
		if one.May = []string{p}; st.CheckCode(id, one) != nil {
			held := slices.DeleteFunc(slices.Clone(c.May), func(q string) bool { return !me.Can(q) })
			next := "nfltr machines add " + a.Name
			if len(held) > 0 {
				next += " --may " + strings.Join(held, ",")
			}
			return fmt.Errorf("this machine holds no %s power itself (it may: %s), and a code hands on at most what its maker holds: %s, or %w; nothing was made", p, mayText(me.May), next, admins)
		}
	}
	return fmt.Errorf("%w; nothing was made", st.CheckCode(id, c))
}

// namesNo says what did not give machine m the power p: its code, or, when
// it joined by none (an invite; a machine the root added), its entry.
func namesNo(m orglog.Machine, p string) string {
	if m.Code == "" {
		return "its entry in the organisation's member log names no " + p + " power"
	}
	return "the code it joined with named no " + p + " power"
}

// joinAgain names the commands that give machine name, whose code or entry
// named no power, the powers to administer and add machines: a join by a new
// code under a new name, since a name is certified once. The hosted relay's
// admin_required refusal names the same.
func joinAgain(st *orglog.State, name string) string {
	again := name
	for i := 2; slices.ContainsFunc(slices.Collect(maps.Values(st.Machines)), func(m orglog.Machine) bool { return m.Machine == again }); i++ {
		again = fmt.Sprintf("%s-%d", name, i)
	}
	return fmt.Sprintf("to give this machine that power, join it again under a new name: there nfltr machines add '%s*' --may %s,%s, then here nfltr logout and nfltr login --machine %s --join - with the code it prints", again, orglog.MayAdmin, orglog.MayEnrol, again)
}

// mayText is powers in words: "admin, enrol", or "nothing".
func mayText(may []string) string {
	if len(may) == 0 {
		return "nothing"
	}
	return strings.Join(may, ", ")
}

// CodeRow is one open code of the organisation (nfltr machines codes).
type CodeRow struct {
	ID      string    `json:"id"`
	Maker   string    `json:"maker"` // the machine that made it; "owner": the root
	Person  string    `json:"person"`
	Names   []string  `json:"names"`
	Groups  []string  `json:"groups"`
	May     []string  `json:"may"`
	Left    int       `json:"uses_left"`
	Expires time.Time `json:"expires"`
}

// codeIDLen is how much of a code's id the commands show: enough to tell
// the open codes of one organisation apart; cancel takes any unique part
// from its start.
const codeIDLen = 12

func shortID(id string) string {
	if len(id) > codeIDLen {
		return id[:codeIDLen]
	}
	return id
}

// makerName is the name of the machine whose key signed code c in st
// ("owner": the root; a key no longer in the log: "a removed machine").
func makerName(st *orglog.State, c orglog.CodeInfo) string {
	if c.ByRoot {
		return "owner"
	}
	if m, ok := st.Machines[c.Maker]; ok {
		return m.Machine
	}
	if a, ok := st.Admins[c.Maker]; ok && a.Machine != "" {
		return a.Machine
	}
	return "a removed machine"
}

// OpenCodes is the organisation's open codes, read on a member machine
// from the member log its issuer publishes: those with a use left that
// nothing stopped and whose life has not ended at now.
func OpenCodes(now time.Time) ([]CodeRow, error) { return openCodes(defaultEnv(), now) }

func openCodes(e env, now time.Time) ([]CodeRow, error) {
	o, err := memberLink(e, "codes")
	if err != nil {
		return nil, err
	}
	st := o.l.State()
	rows := []CodeRow{}
	for _, c := range st.Codes() {
		if c.Left() == 0 || !now.Before(c.Expires) {
			continue
		}
		rows = append(rows, CodeRow{ID: shortID(c.ID), Maker: makerName(st, c), Person: c.Person, Names: c.Names, Groups: c.Groups, May: c.May, Left: c.Left(), Expires: c.Expires})
	}
	return rows, nil
}

// memberLink is linkOf on this machine for nfltr machines <cmd>; a
// machine in no organisation is told where the command runs.
func memberLink(e env, cmd string) (*orgLink, error) {
	m, err := orgmachine.Open(filepath.Join(e.dir, "machine"))
	if err != nil || !m.HoldsLog() {
		return nil, fmt.Errorf("this machine is in no organisation: run nfltr machines %s on a machine in it (to join this one: nfltr machines add NAME there, then nfltr join here)", cmd)
	}
	return linkOf(e, m)
}

// Cancelled is what nfltr machines cancel ended: the code's id, the names
// it was for, and the machines that joined with it before (they stay).
type Cancelled struct {
	ID     string
	Names  []string
	Joined []string
}

// AlreadyCancelled: the code was cancelled before; nothing to do.
type AlreadyCancelled struct{ Cancelled }

func (a AlreadyCancelled) Error() string {
	return fmt.Sprintf("code %s was cancelled already", a.ID)
}

// CancelCode ends the code whose id begins with id (nfltr machines codes
// shows it; nfltr machines add printed it): this machine signs a
// code-cancel entry, which the member log takes from the code's maker or
// an admin, and no machine joins with the code after. A code that
// enrolled every machine it was for returns ErrCodeUsed; one cancelled
// before, AlreadyCancelled.
func CancelCode(id string, now time.Time) (Cancelled, error) {
	return cancelCode(defaultEnv(), id, now)
}

func cancelCode(e env, id string, now time.Time) (Cancelled, error) {
	o, err := memberLink(e, "cancel "+id)
	if err != nil {
		return Cancelled{}, err
	}
	st := o.l.State()
	var found []orglog.CodeInfo
	for _, c := range st.Codes() {
		if id != "" && strings.HasPrefix(c.ID, id) {
			found = append(found, c)
		}
	}
	switch {
	case len(found) == 0:
		return Cancelled{}, fmt.Errorf("the organisation has no code %s: nfltr machines codes lists the open ones; nothing was changed", id)
	case len(found) > 1:
		return Cancelled{}, fmt.Errorf("%d codes begin with %s: give more of the id (nfltr machines codes shows them); nothing was changed", len(found), id)
	}
	c := found[0]
	done := Cancelled{ID: shortID(c.ID), Names: c.Names}
	for _, m := range st.Machines {
		if m.Code == c.ID {
			done.Joined = append(done.Joined, m.Machine)
		}
	}
	slices.Sort(done.Joined)
	switch {
	case c.Stopped == orglog.CodeCancelled:
		return done, AlreadyCancelled{done}
	case c.Spent >= c.Uses:
		return done, codeUsed(done)
	}
	_, admin := st.Admins[o.id]
	if o.id != c.Maker && !admin { // the log's rule (orglog OpCodeCancel), said here before anything is signed
		return done, fmt.Errorf("only the machine that made code %s (%s) or an admin's machine cancels it: run nfltr machines cancel %s there; nothing was changed", done.ID, makerName(st, c), done.ID)
	}
	if err := o.append(orglog.OpCodeCancel, orglog.CodeCancel{Code: c.ID}, now); err != nil {
		return done, fmt.Errorf("code %s was not cancelled: %w; run nfltr machines cancel %s again", done.ID, err, done.ID)
	}
	return done, nil
}

// codeUsed: the code enrolled every machine it was for; cancel has
// nothing left to end.
func codeUsed(c Cancelled) error {
	if len(c.Joined) == 0 {
		return fmt.Errorf("%w: code %s enrolled its machines, none of them still in the organisation; nothing to do", ErrCodeUsed, c.ID)
	}
	return fmt.Errorf("%w: a machine joined with code %s (%s). If that was not yours, remove it: nfltr machines revoke %s", ErrCodeUsed, c.ID, strings.Join(c.Joined, ", "), c.Joined[0])
}

// MachineScope is what the member log says a machine joined by: its
// code's id ("": by no code) and the powers its entry names.
type MachineScope struct {
	Code string
	May  []string
}

// MachineScopes is, by machine name, what the member log this machine
// holds (signed, pinned to the root) says each machine joined by, for
// nfltr machines list; nil on a machine in no organisation.
func MachineScopes() map[string]MachineScope { return machineScopes(defaultEnv()) }

func machineScopes(e env) map[string]MachineScope {
	m, err := orgmachine.Open(filepath.Join(e.dir, "machine"))
	if err != nil || !m.HoldsLog() {
		return nil
	}
	l, err := heldLog(m)
	if err != nil {
		return nil
	}
	out := map[string]MachineScope{}
	for _, lm := range l.State().Machines {
		out[lm.Machine] = MachineScope{Code: shortID(lm.Code), May: slices.Clone(lm.May)}
	}
	return out
}

// JoinAs is the join bundle join asking for the machine name name: the
// name in a code's text is a hint of what to ask for, and the signed code
// entry decides which names it takes (nfltr join --machine). A bundle
// that carries no code is returned as it is.
func JoinAs(join []byte, name string) []byte {
	_, _, tok, err := ParseJoinBundle(join)
	if err != nil || name == "" {
		return join
	}
	orgID, key, _, ok, err := parseCode(tok)
	if !ok || err != nil {
		return join
	}
	return []byte(strings.Replace(string(join), "token "+tok, "token "+formatCode(orgID, key, name), 1))
}

// reviewCode is what nfltr join prints of a code before the code's key
// signs anything, read from the signed code entry c: the name, the
// person, the groups and the powers this machine gets. A code whose life
// ended is refused there.
func reviewCode(e env, orgID, name string) func(orglog.CodeInfo) error {
	return func(c orglog.CodeInfo) error {
		if !e.now().Before(c.Expires) {
			return fmt.Errorf("this code ended at %s: ask for a new one (on a machine of the organisation: nfltr machines add %s); nothing was changed", c.Expires.UTC().Format(time.RFC3339), name)
		}
		whose := "a machine of " + c.Person
		if c.Person == ownerPerson(orgID) {
			whose = "a machine of the organisation's owner"
		}
		fmt.Fprintf(e.stdout, "The organisation's signed member log says of this code: this machine joins as %s, %s, in group %s, %s.\n", name, whose, strings.Join(c.Groups, ","), mayDoes(c.May))
		return nil
	}
}

// mayDoes is what a machine holding the powers may does for the
// organisation, in words.
func mayDoes(may []string) string {
	if len(may) == 0 {
		return "with no admin powers: it uses and serves what the access rules allow"
	}
	words := map[string]string{orglog.MayApprove: "approve access requests", orglog.MayAdmin: "administer the organisation", orglog.MayEnrol: "add machines", orglog.MayManageOwn: "revoke its person's other machines"}
	var does []string
	for _, p := range may {
		does = append(does, words[p])
	}
	return "and may " + strings.Join(does, ", ")
}

// codeRefusal is a join's refusal by its code, with the one command that
// leads on: err is the member log's reason (an *orglog.CodeError, read
// before anything was signed) or the issuer's answer.
func codeRefusal(err error, name string) error {
	again := fmt.Sprintf("ask for a new code (on a machine of the organisation: nfltr machines add %s)", strings.TrimSuffix(name, "*"))
	var ce *orglog.CodeError
	if !errors.As(err, &ce) {
		if errors.Is(err, orgpki.ErrRefused) && !strings.Contains(err.Error(), "nfltr machines add") {
			return fmt.Errorf("%w; %s", err, again)
		}
		return err
	}
	switch ce.Why {
	case orglog.CodeName:
		return fmt.Errorf("%w: run nfltr join --machine NAME with a name the code takes; nothing was changed", err)
	case orglog.CodeSpent:
		return fmt.Errorf("this code was used: %w; %s; nothing was changed", err, again)
	case orglog.CodeCancelled:
		return fmt.Errorf("%w (nfltr machines cancel); %s; nothing was changed", err, again)
	case orglog.CodeOld: // it names the command itself, also to an issuer's answer
		return fmt.Errorf("%w; nothing was changed", err)
	case orglog.CodeMakerGone, orglog.CodeOutgrown:
		return fmt.Errorf("this code enrols no machine any more: %w; %s; nothing was changed", err, again)
	}
	return fmt.Errorf("the organisation's member log holds no such code (%w): it was made for another organisation, or its issuer has not published it yet; run nfltr join again, or %s; nothing was changed", err, again)
}
