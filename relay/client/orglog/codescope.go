// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// A join code names what the machine it enrols may become
// (spec/codescope/CodeScope.tla): the code entry's scope is its maker's to
// sign, inside what the maker holds itself; a redeem is taken only inside
// the scope, while the code has a use left, was not cancelled, and its
// maker is still a key of the log whose own groups and powers cover the
// scope. Every holder replays this rule (State.apply); the sequencer
// applies it first and adds the code's life (Log.Append).

// Why a code, or an invite, enrols no machine (CodeError.Why; CodeExpired).
const (
	CodeUnknown   = "unknown"    // no code of this log
	CodeName      = "name"       // the name asked for is none the code names
	CodeSpent     = "spent"      // it enrolled its count of machines
	CodeCancelled = "cancelled"  // a code-cancel entry names it
	CodeMakerGone = "maker-gone" // its maker (or its person) was removed, undelegated or rotated out
	CodeOutgrown  = "outgrown"   // its maker no longer holds a group or a power it names
	CodeOld       = "old"        // it is from before codes named names and powers
)

// CodeError is why a redeem is not taken: Why is one of the Code*
// reasons, Code the code's id ("" when unknown).
type CodeError struct {
	Why  string
	Code string
	msg  string
}

func (e *CodeError) Error() string { return e.msg }

// CodeInfo is a code of the log's chain: its scope as its maker signed
// it, the machines it enrolled so far, and whether it still enrols.
type CodeInfo struct {
	ID      string // the code entry's id
	N       uint64 // and its position on the chain
	Key     string // the one-shot key's KeyID
	Maker   string // the KeyID that signed it
	ByRoot  bool   // Maker was the root then
	Person  string
	Names   []string
	Groups  []string
	May     []string
	Uses    int // the machines it enrols in all
	Spent   int // the redeems the chain holds
	Expires time.Time
	// Stopped: why the code enrols no further machine whatever its uses
	// and its life (a Code* reason; "": nothing stops it).
	Stopped string
}

// Left is the machines the code may still enrol (0 once stopped).
func (c CodeInfo) Left() int {
	if c.Stopped != "" {
		return 0
	}
	return max(c.Uses-c.Spent, 0)
}

// Can reports whether the machine's entry names the power p (one of
// Powers).
func (m Machine) Can(p string) bool { return slices.Contains(m.May, p) }

// Powers is every power a machine may hold: MayApprove, MayAdmin,
// MayEnrol, MayManageOwn.
func Powers() []string { return []string{MayApprove, MayAdmin, MayEnrol, MayManageOwn} }

// MatchName reports whether name is one names lets a machine take: equal
// to one of them, or beginning with one's prefix before its final *.
func MatchName(names []string, name string) bool {
	for _, n := range names {
		if p, wild := strings.CutSuffix(n, "*"); wild && strings.HasPrefix(name, p) && name != "" || n == name {
			return true
		}
	}
	return false
}

// checkScope: a code body's scope is well formed.
func checkScope(b *Code) error {
	if len(b.Names) == 0 {
		return fmt.Errorf("a code names the machine names it may take")
	}
	for i, n := range b.Names {
		if n == "" || strings.Contains(strings.TrimSuffix(n, "*"), "*") || slices.Contains(b.Names[:i], n) {
			return fmt.Errorf("name %q: a name, or a prefix ending in *, once", n)
		}
	}
	if err := checkPowers(b.May); err != nil {
		return err
	}
	if b.Uses < 0 || b.Uses > MaxCodeUses {
		return fmt.Errorf("%d uses: 1 to %d machines", b.Uses, MaxCodeUses)
	}
	return nil
}

// checkPowers: may names powers of Powers, each once.
func checkPowers(may []string) error {
	for i, p := range may {
		if !slices.Contains(Powers(), p) || slices.Contains(may[:i], p) {
			return fmt.Errorf("power %q: %s, each once", p, strings.Join(Powers(), ", "))
		}
	}
	return nil
}

// checkMay is "" when the key by (the root's or an admin's: the caller's
// check) may name the powers may in a machine-add or an invite for person:
// the root any, for anyone; an admin, as in a code, only for its own
// person, else it could file a machine that approves or enrols as another.
func (s *State) checkMay(by, person string, may []string) string {
	if err := checkPowers(may); err != nil {
		return err.Error()
	}
	if len(may) == 0 || by == s.Root {
		return ""
	}
	a, ok := s.makerOf(by)
	if !ok || a.person != person {
		return fmt.Sprintf("only the root names powers (%s) for a machine of %s: an admin adds another person's machine with none", strings.Join(may, ","), person)
	}
	return a.within(person, nil, may)
}

// authority is what a maker other than the root holds itself: its person,
// its groups (anyGroup: an admin key, every group the issuer issues) and
// its powers.
type authority struct {
	person   string
	groups   []string
	anyGroup bool
	may      []string
}

// makerOf is the authority of the key by: an admin key the root
// delegated, or a member's machine by its own entry.
func (s *State) makerOf(by string) (authority, bool) {
	if a, ok := s.Admins[by]; ok {
		return authority{person: a.Person, anyGroup: true, may: Powers()}, true
	}
	if m, ok := s.Machines[by]; ok && !s.Removed[by] && !s.RemovedPersons[m.Person] && s.sponsored(m) {
		return authority{person: m.Person, groups: m.Groups, may: m.May}, true
	}
	return authority{}, false
}

// within is "" when a scope (person, groups, powers) is inside a: a's own
// person, no group and no power a lacks, and a enrols at all; else what
// is outside (CodeScope.tla Within, Covers).
func (a authority) within(person string, groups, may []string) string {
	if person != a.person {
		return fmt.Sprintf("person %s is not the maker's own (%s): only the root makes a code for another person", person, a.person)
	}
	if !slices.Contains(a.may, MayEnrol) {
		return "the maker may not enrol: its own entry names no enrol"
	}
	for _, g := range groups {
		if !a.anyGroup && !slices.Contains(a.groups, g) {
			return fmt.Sprintf("group %s is outside the maker's groups %v", g, a.groups)
		}
	}
	for _, p := range may {
		if !slices.Contains(a.may, p) {
			return fmt.Sprintf("power %s is outside the maker's powers %v", p, a.may)
		}
	}
	return ""
}

// checkCode is "" when the log's rule takes a code entry with the scope b
// signed by the key by on this state: a well-formed scope for a person of
// the log, the root's, or inside what its maker holds itself.
func (s *State) checkCode(by string, b *Code) string {
	if _, ok := s.Persons[b.Person]; !ok {
		return b.Person + " is no person"
	}
	if err := checkScope(b); err != nil {
		return err.Error()
	}
	if by == s.Root {
		return ""
	}
	a, ok := s.makerOf(by)
	if !ok {
		return "the root, an admin or a member's machine makes a code"
	}
	return a.within(b.Person, b.Groups, b.May) // BIND:cs.within
}

// CheckCode is nil when the log's rule takes a code entry with the scope
// b (its person, names, groups, powers and uses) signed by the key by
// (its KeyID) on this state, else an ErrAuthority that names what is
// outside the maker's own authority: what nfltr machines add checks
// before anything is signed.
func (s *State) CheckCode(by string, b Code) error {
	if why := s.checkCode(by, &b); why != "" {
		return fmt.Errorf("%w: %s", ErrAuthority, why)
	}
	return nil
}

// OLD ENTRIES: history, read and never written. An organisation made before
// codes named names and powers holds such codes, and removals its machines
// of no power signed, at the start of its log. Every member replays that log
// from its first entry, and an entry refused there would leave out the
// machines the codes enrolled, bring the removed ones back and put every
// later entry off the chain: a fork. So oldCode, isOldCode, checkOldCode,
// oldRemove, namesNames, Entry.old, oneShot.old and oldRemoves say what the
// log took back then, and give nothing more: the sequencer appends no such
// code, no redeem of one and no such removal (Log.Append), and no such code
// or removal is read after the log's first code that names names, or its first
// entry two keys sign (strict.go). They can
// go only when no log with such an entry is left.
//
// oldCode is a code's body as nfltr wrote it before codes named names and
// powers: its line, signed bytes and id are the bytes received (Parse), and
// its machines took any name and hold no power.
type oldCode struct {
	Key     string   `json:"key"`
	Person  string   `json:"person"`
	Groups  []string `json:"groups"`
	Expires string   `json:"expires"`
}

// isOldCode: body is the old form's one encoding, with no names field
// (null and [] are the new form's, which checkScope refuses).
func isOldCode(body []byte) bool {
	var o oldCode
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(&o) != nil {
		return false
	}
	b, err := encode(&o)
	return err == nil && bytes.Equal(b, body)
}

// checkOldCode is checkCode for an old code entry: the rule its log was
// written under (the root, an admin, or a machine of the person within its
// own groups; no enrol power, which no entry named then). None follows a
// code that names names: a log written by this nfltr takes no step back.
func (s *State) checkOldCode(by string, b *Code) string {
	if s.namesNames() {
		return "a code that names no names follows one that does"
	}
	if s.strict() { // OLDCODE: strict.go
		return "a code that names no names follows an entry only a newer nfltr writes"
	}
	if _, ok := s.Persons[b.Person]; !ok {
		return b.Person + " is no person"
	}
	if _, admin := s.Admins[by]; admin || by == s.Root {
		return ""
	}
	own, mine := s.Machines[by]
	if !mine || own.Person != b.Person || slices.ContainsFunc(b.Groups, func(g string) bool { return !slices.Contains(own.Groups, g) }) {
		return fmt.Sprintf("the root, an admin or a machine of %s within its own groups makes a code", b.Person)
	}
	return ""
}

// namesNames: the chain holds a code that names names: its history from
// before ends there, and the old rules take nothing more on it.
func (s *State) namesNames() bool {
	for _, o := range s.oneShots {
		if o.op == OpCode && !o.old {
			return true
		}
	}
	return false
}

// oldRemove: a removal checkRemove refuses is one the log's old rule took,
// any machine removing another of its person (one of an old code, or one a
// machine-add or an invite of before added: neither names a power, and
// neither has a thing more to write by it). Refused by a
// reader, the removed machine would be a member again and every later entry
// off the chain. It is read, never written (Log.Append), and counts on its
// own chain only (Log.removeEverywhere).
func (s *State) oldRemove(by string, m Machine) bool {
	own, mine := s.Machines[by]
	return mine && own.Person == m.Person && !s.namesNames() && !s.strict()
}

// checkRemove is "" when the log's rule takes a machine-remove of the
// machine m signed by the key by on this state: the root's or an admin
// key's; m's own; or another machine's of m's person whose own entry
// names manage-own or admin (CodeScope.tla Remove). The powers are the
// entry's, never what a certificate or a request says of them: a machine
// whose code named none leaves, and removes no other.
func (s *State) checkRemove(by string, m Machine) string {
	if _, admin := s.Admins[by]; admin || by == s.Root || by == m.Key {
		return ""
	}
	own, mine := s.Machines[by]
	if !mine || own.Person != m.Person {
		return fmt.Sprintf("the root, an admin or a machine of %s removes its machine", m.Person)
	}
	if !own.Can(MayManageOwn) && !own.Can(MayAdmin) { // OWN: a power the signer's entry names
		return fmt.Sprintf("machine %s may not remove another machine of %s: its own entry names neither %s nor %s", own.Machine, m.Person, MayManageOwn, MayAdmin)
	}
	return ""
}

// CheckRemove is nil when the log's rule takes a removal of the machine
// key signed by the key by (KeyIDs) on this state, else an ErrAuthority:
// what nfltr machines revoke checks before anything is signed.
func (s *State) CheckRemove(by, key string) error {
	m, ok := s.Machines[key]
	if !ok {
		return fmt.Errorf("%w: %s is no machine", ErrAuthority, short(key))
	}
	if why := s.checkRemove(by, m); why != "" {
		return fmt.Errorf("%w: %s", ErrAuthority, why)
	}
	return nil
}

// covers is nil while the maker of the code o may still enrol what o
// names: the root that is still the root, or a key of the log, not
// removed, undelegated or rotated out, whose own groups and powers cover
// the scope now (CodeScope.tla Covers, Unmake, Demote).
func (s *State) covers(o *oneShot) *CodeError {
	if o.by == s.Root {
		return nil
	}
	if s.Removed[o.by] || o.byAdmin && s.Undelegated[o.by] { // CodeScope.tla gone
		return &CodeError{CodeMakerGone, o.entry, fmt.Sprintf("the code's maker %s was removed, undelegated or rotated out", short(o.by))}
	}
	a, ok := s.makerOf(o.by)
	if !ok {
		return &CodeError{CodeMakerGone, o.entry, fmt.Sprintf("the code's maker %s is no member", short(o.by))}
	}
	if why := a.within(o.person, o.groups, o.may); why != "" {
		return &CodeError{CodeOutgrown, o.entry, "the code names more than its maker holds now: " + why}
	}
	return nil
}

// stopped is why the code o enrols no further machine whatever its uses:
// cancelled, its person removed, from before codes named names, or its
// maker gone or outgrown.
func (s *State) stopped(o *oneShot) *CodeError {
	if o.cancelled {
		return &CodeError{CodeCancelled, o.entry, "the code was cancelled"}
	}
	if o.used { // its person was removed (apply, OpPersonRemove)
		return &CodeError{CodeMakerGone, o.entry, fmt.Sprintf("the code's person %s was removed", o.person)}
	}
	if o.old { // CodeScope.tla NoOldUse
		return &CodeError{CodeOld, o.entry, "an older nfltr made this code, which says neither the machine's name nor what it may do, so it enrols no machine: run nfltr machines add NAME for a new one, then nfltr join with that"}
	}
	if err := s.covers(o); err != nil {
		return err
	}
	return nil
}

// CheckRedeem is nil when the log's rule takes a redeem the code key
// (its KeyID) signs for a machine named name on this state, else a
// *CodeError: what nfltr join shows before it signs, and what the
// sequencer answers. The code's life is the sequencer's (Log.Append).
func (s *State) CheckRedeem(key, name string) error {
	if err := s.checkRedeem(key, name); err != nil {
		return err
	}
	if o := s.oneShots[key]; o.old { // read in the chain, taken no more
		return s.stopped(o)
	}
	return nil
}

func (s *State) checkRedeem(key, name string) *CodeError {
	o := s.oneShots[key]
	if o == nil || o.op != OpCode {
		return &CodeError{CodeUnknown, "", "signed by no code key"}
	}
	if err := s.stopped(o); err != nil && (err.Why != CodeOld || s.strict()) { // OLD ENTRIES: an old code's redeem in the chain is history, also after its maker went; none follows the strict rules (strict.go)
		return err
	}
	if o.spent >= o.uses {
		return &CodeError{CodeSpent, o.entry, fmt.Sprintf("the code enrolled its %d of %d machines", o.spent, o.uses)}
	}
	if !MatchName(o.names, name) {
		return &CodeError{CodeName, o.entry, fmt.Sprintf("the code names %s, not %s", strings.Join(o.names, ", "), name)}
	}
	return nil
}

// Codes is every code of the chain, in the chain's order.
func (s *State) Codes() []CodeInfo {
	var out []CodeInfo
	for key, o := range s.oneShots {
		if o.op == OpCode {
			out = append(out, s.codeInfo(key, o))
		}
	}
	slices.SortFunc(out, func(a, b CodeInfo) int { return cmp.Compare(a.N, b.N) })
	return out
}

// Code is the code whose one-shot key's KeyID is key.
func (s *State) Code(key string) (CodeInfo, bool) {
	o := s.oneShots[key]
	if o == nil || o.op != OpCode {
		return CodeInfo{}, false
	}
	return s.codeInfo(key, o), true
}

func (s *State) codeInfo(key string, o *oneShot) CodeInfo {
	c := CodeInfo{ID: o.entry, N: o.n, Key: key, Maker: o.by, ByRoot: o.byRoot, Person: o.person,
		Names: slices.Clone(o.names), Groups: slices.Clone(o.groups), May: slices.Clone(o.may),
		Uses: o.uses, Spent: o.spent, Expires: o.expires}
	if err := s.stopped(o); err != nil {
		c.Stopped = err.Why
	}
	return c
}

// cancelCode marks the code or the invite whose entry id is code cancelled.
func (s *State) cancelCode(code string) {
	if o := s.oneShots[s.codes[code]]; o != nil {
		o.cancelled = true
	}
}

// checkCodeLife: the sequencer takes a code or an invite entry only with a
// life of at most MaxCodeLife from now (CodeScope.tla MakeCode's life).
func checkCodeLife(e *Entry, now time.Time) error {
	var b struct{ Expires string }
	if err := e.decode(&b); err != nil {
		return err
	}
	t, err := time.Parse(time.RFC3339, b.Expires)
	if err != nil {
		return nil // apply refuses it
	}
	if t.Sub(now) > MaxCodeLife { // LIFE: a code lives at most MaxCodeLife
		return fmt.Errorf("%w: %s entry %d: it ends at %s, more than %d days after the sequencer's clock", ErrAuthority, e.Op, e.N, b.Expires, int(MaxCodeLife/(24*time.Hour)))
	}
	return nil
}
