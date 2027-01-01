// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"crypto"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"
)

// ErrAuthority: an entry its signer may not sign at its position (the
// design's table "Operations and who may sign them").
var ErrAuthority = errors.New("orglog: not the signer's authority")

// errStop: a critical entry of a kind this release does not know, on the
// chain of the state it was given (Log.Stopped).
var errStop = errors.New("orglog: the log stops at this entry")

// Machine is a key the log admits: its machine name, person and groups.
type Machine struct {
	Key     string   // KeyID
	Machine string   // name
	Person  string   // email
	Groups  []string // The root's
	// May: what the machine may do for its person (Powers): the powers its
	// code, its machine-add or its invite names, whoever signed that entry.
	// One that names none gives none, and so does every machine-add and
	// invite from before they named any, the root's too; a paired machine
	// holds none. Code: the id of the code that enrolled it ("": none did).
	May   []string
	Code  string
	Entry string // the id of the entry that added it
	// By is the KeyID that made it: the root or admin key of its
	// machine-add, the invite's or code's signer of its join or redeem;
	// ByRoot: By was the root then.
	By     string
	ByRoot bool
	// Sponsors: a paired machine's approver keys (KeyIDs), its pair
	// act's and its re-signs'; it stands while one of them does.
	Sponsors []string
}

// Admin is a delegated admin device key (the machine's org key).
type Admin struct {
	Key, Person, Machine string
}

// Passkey is an approver key: a person's passkey the root enrolled: it signs grant acts
// (client/orgid VerifyPasskeyAct) and nothing else: no entry, no session,
// no admin.
type Passkey struct {
	Key          string // KeyID
	Person       string
	RPID, Origin string   // both empty: a phone app's key (App)
	Scope        []string // WHERE/SERVICE places; empty: every service of Person
	Pub          *ecdsa.PublicKey
}

// App reports whether k is a phone app's key: it signs a grant act's
// challenge with ECDSA itself, with no WebAuthn assertion around it.
func (k Passkey) App() bool { return k.RPID == "" && k.Origin == "" }

// InScope reports whether the root's delegation lets k answer for the
// service at where (spec/phoneapprove ScopedOnly).
func (k Passkey) InScope(where, service string) bool {
	return len(k.Scope) == 0 || slices.Contains(k.Scope, where+"/"+service)
}

// validScope: each place is WHERE/SERVICE, WHERE a machine: or group:
// name, none twice.
func validScope(scope []string) bool {
	for i, p := range scope {
		w, svc, ok := strings.Cut(p, "/")
		k, n, kok := strings.Cut(w, ":")
		if !ok || !kok || n == "" || svc == "" || (k != "machine" && k != "group") || strings.ContainsAny(n+svc, " /:\x00") || slices.Contains(scope[:i], p) {
			return false
		}
	}
	return true
}

// Person is a member or a guest.
type Person struct {
	Email string
	Guest bool
}

// Place names a service's approvers: the service and the place it runs.
type Place struct{ Service, Place string }

// oneShot is an invite or add-code key the log authorised.
type oneShot struct {
	op      string // OpInvite or OpCode
	person  string
	guest   bool
	groups  []string
	may     []string // the powers its machines get
	expires time.Time
	used    bool
	by      string // the KeyID that signed the invite or code
	byRoot  bool   // by was the root then
	// Its entry's id and position, its cancel. And a code's scope and use
	// (codescope.go): the names a redeem may take, the machines it enrols
	// and has enrolled on this chain.
	names     []string
	uses      int
	spent     int
	entry     string
	n         uint64
	byAdmin   bool // by was an admin key then
	cancelled bool
	old       bool // a code of the old form (codescope.go, OLD ENTRIES)
}

// State is what a log admits: the result of its chosen chain, less every
// valid removal seen on any branch.
type State struct {
	Org      string // the genesis id
	Name     string
	Root     string   // the root's KeyID
	Recovery []string // the recovery keys' KeyIDs, the first and the second
	// Joint: both recovery keys replace the root (keys.go). RootChange and
	// RecoveryChange are the entries that made the root and each recovery
	// key; N 0: the genesis did. Passed: the entries of kinds this release
	// does not know.
	Joint          bool
	RootChange     KeyChange
	RecoveryChange [2]KeyChange
	Passed         []Passed
	Domains        []string
	Persons        map[string]Person
	Machines       map[string]Machine // by KeyID
	Admins         map[string]Admin   // by KeyID
	// Approvers: the persons the root named for a service.
	Approvers map[Place][]string
	// ApproverCaps: the longest grant the root lets the approvers of a
	// service sign (Approvers.MaxS); absent: no cap.
	ApproverCaps map[Place]time.Duration
	// ApproverKeys: the passkeys the root enrolled, by KeyID; a removed
	// one is in Removed.
	ApproverKeys map[string]Passkey
	// Removed: every key that signs and admits nothing more (removed
	// machines, rotated roots, replaced recovery keys); Undelegated: the admin keys that sign as
	// admins no more (their machines stay members); RemovedPersons the
	// same for persons. None ever shrinks.
	Removed        map[string]bool
	Undelegated    map[string]bool
	RemovedPersons map[string]bool
	// LeftAt: the persons whose last machine removed itself (nfltr people
	// leave), and that entry's date. It only shows; a machine of theirs added
	// since ends it.
	LeftAt map[string]time.Time

	keys     map[string]crypto.PublicKey // every signer's key, by KeyID
	roots    map[string]bool             // Root and every root before it, by KeyID
	oneShots map[string]*oneShot
	codes    map[string]string // a code's or an invite's entry id -> its one-shot key's KeyID
	// The removals taken by oldRemove, by entry id: they count on their own
	// chain only (codescope.go, OLD ENTRIES).
	oldRemoves map[string]bool
	// The removals a machine that is no admin's signed -> the entry that added
	// the machine it removed (Log.counts).
	memberRemoves map[string]string
	// The machine names the chain took that are no DNS label (strict.go).
	oddNames map[string]bool
	gone     map[string]bool     // the machines a passed-over removal names (passOver), by KeyID
	twins    map[string][]string // a machine by a name so freed -> those that had it (addMachine)
	left     map[string]string   // a machine the root or an admin removed -> its person
	asStrict bool                // Breaches: strict from the first entry
	dates    []dateMark          // the entries' dates (dated, latestSince)
	pairSids map[string]bool     // the QR sessions paired
	pairActs map[string]PairAct  // a paired machine's act, by its KeyID
	history  string              // the key changes so far (history)
	rootBy   string              // the recovery key that made Root alone ("": none did)
}

func newState() *State {
	return &State{
		Persons: map[string]Person{}, Machines: map[string]Machine{}, Admins: map[string]Admin{},
		Approvers: map[Place][]string{}, ApproverCaps: map[Place]time.Duration{}, ApproverKeys: map[string]Passkey{}, Removed: map[string]bool{}, Undelegated: map[string]bool{}, RemovedPersons: map[string]bool{}, LeftAt: map[string]time.Time{},
		keys: map[string]crypto.PublicKey{}, roots: map[string]bool{}, oneShots: map[string]*oneShot{}, codes: map[string]string{}, oldRemoves: map[string]bool{}, memberRemoves: map[string]string{}, oddNames: map[string]bool{}, gone: map[string]bool{}, twins: map[string][]string{}, left: map[string]string{},
		pairSids: map[string]bool{}, pairActs: map[string]PairAct{},
	}
}

func (s *State) clone() *State {
	c := *s
	c.Persons, c.Machines, c.Admins = maps.Clone(s.Persons), maps.Clone(s.Machines), maps.Clone(s.Admins)
	c.Approvers, c.Removed, c.RemovedPersons = maps.Clone(s.Approvers), maps.Clone(s.Removed), maps.Clone(s.RemovedPersons)
	c.ApproverCaps, c.LeftAt = maps.Clone(s.ApproverCaps), maps.Clone(s.LeftAt)
	c.Undelegated, c.ApproverKeys = maps.Clone(s.Undelegated), maps.Clone(s.ApproverKeys)
	c.keys, c.roots = maps.Clone(s.keys), maps.Clone(s.roots)
	c.pairSids, c.pairActs = maps.Clone(s.pairSids), maps.Clone(s.pairActs)
	c.dates = slices.Clone(s.dates)
	c.Recovery, c.Passed = slices.Clone(s.Recovery), slices.Clone(s.Passed)
	c.codes, c.oldRemoves = maps.Clone(s.codes), maps.Clone(s.oldRemoves)
	c.memberRemoves, c.oddNames = maps.Clone(s.memberRemoves), maps.Clone(s.oddNames)
	c.gone, c.twins, c.left = maps.Clone(s.gone), maps.Clone(s.twins), maps.Clone(s.left)
	c.oneShots = make(map[string]*oneShot, len(s.oneShots))
	for k, o := range s.oneShots {
		oc := *o
		c.oneShots[k] = &oc
	}
	return &c
}

// Admits is the machine key's entry when the log admits it: added on the
// chosen chain, neither it nor its person removed on any branch, and,
// paired, a key that vouches for it standing (PairQr Standing).
func (s *State) Admits(key string) (Machine, bool) {
	m, ok := s.Machines[key]
	if !ok || s.Removed[key] || s.RemovedPersons[m.Person] || !s.sponsored(m) {
		return Machine{}, false
	}
	return m, true
}

// only drops from s what o, the state another copy of the same key change gives,
// does not admit too (CopyOrder.tla Admit), and removes what o removed. A
// machine in other groups there is in those that both name.
func (s *State) only(o *State) {
	for k, m := range s.Machines {
		x, ok := o.Machines[k]
		if !ok || x.Person != m.Person || x.Machine != m.Machine {
			delete(s.Machines, k)
			continue
		}
		m.Groups, m.May = both(m.Groups, x.Groups), both(m.May, x.May)
		s.Machines[k] = m
	}
	maps.DeleteFunc(s.Admins, func(k string, _ Admin) bool { _, ok := o.Admins[k]; return !ok })
	maps.DeleteFunc(s.Persons, func(k string, _ Person) bool { _, ok := o.Persons[k]; return !ok })
	maps.DeleteFunc(s.ApproverKeys, func(k string, _ Passkey) bool { _, ok := o.ApproverKeys[k]; return !ok })
	maps.Copy(s.Removed, o.Removed)
	maps.Copy(s.Undelegated, o.Undelegated)
	maps.Copy(s.RemovedPersons, o.RemovedPersons)
}

// both is what a and b hold, in a's order.
func both(a, b []string) []string {
	if slices.Equal(a, b) {
		return a
	}
	return slices.DeleteFunc(slices.Clone(a), func(s string) bool { return !slices.Contains(b, s) })
}

// Knew reports whether the log named key (its KeyID) at any time on the
// chosen chain, or on any branch as removed: a machine's, an admin's, the
// root's, a recovery key's, an approver key's or a one-shot key. A key it
// never named belongs to nobody the organisation could remove.
func (s *State) Knew(key string) bool {
	_, signer := s.keys[key]
	return signer || s.Removed[key] || s.ApproverKeys[key].Key != ""
}

// ApproverKeyOf is the passkey whose KeyID is key when the log admits it:
// enrolled on the chosen chain, neither it nor its person removed on any
// branch.
func (s *State) ApproverKeyOf(key string) (Passkey, bool) {
	k, ok := s.ApproverKeys[key]
	if !ok || s.RemovedPersons[k.Person] { // a removed key is deleted (apply, removeEverywhere)
		return Passkey{}, false
	}
	return k, true
}

// OneShot is the op (OpInvite or OpCode), person and use of the one-shot
// key whose KeyID is key; ok false when the log names no such key (a
// sequencer's check before it appends the key's join or redeem). A code
// is used once it enrols no further machine (its count spent, cancelled,
// its maker gone: Code has the reason).
func (s *State) OneShot(key string) (op, person string, used, ok bool) {
	o := s.oneShots[key]
	if o == nil {
		return "", "", false, false
	}
	if o.op == OpCode {
		return o.op, o.person, o.spent >= o.uses || s.stopped(o) != nil, true
	}
	return o.op, o.person, o.used, true
}

// ApproversOf is the persons the root named to approve grants to service
// at place.
func (s *State) ApproversOf(service, place string) []string {
	return slices.Clone(s.Approvers[Place{service, place}])
}

// revocation is a signer an entry revokes (undelegate, rotate, and a
// removal by the root or an admin): every other entry of that signer that
// is not in the revocation's own prefix is refused (MemberLog.tla
// NotRevoked).
type revocation struct{ signer, at string }

func authErr(e *Entry, why string, a ...any) error {
	return fmt.Errorf("%w: %s entry %d: %s", ErrAuthority, e.Op, e.N, fmt.Sprintf(why, a...))
}

// apply is applyEntry, and keeps the date of an entry taken.
func (s *State) apply(e *Entry, parent string, n uint64, verified map[string]bool) ([]revocation, error) {
	revs, err := s.applyEntry(e, parent, n, verified)
	if err == nil {
		s.dated(e)
	}
	return revs, err
}

// passOver is e on its own branch where a revocation on another one refuses
// it, or an entry it needs: it adds nothing, and the entries after it are
// checked without it. A machine it removed stays, and only its name is free, for
// an addition after it (addMachine).
func (s *State) passOver(e *Entry) {
	switch e.Op {
	case OpMachineRemove:
		var b MachineRemove
		if e.decode(&b) == nil {
			s.gone[b.Key] = true
		}
	case OpPersonRemove:
		var b PersonRemove
		if e.decode(&b) == nil {
			for k, m := range s.Machines {
				if m.Person == b.Email {
					s.gone[k] = true
				}
			}
		}
	}
}

// removesAny: e, valid on its own branch, removes something this state does not
// hold because an entry that added it is passed over, and its signer may remove
// it: it counts, for a branch where something else added it (a member's only
// where Log.counts has it so).
func (s *State) removesAny(e *Entry) bool {
	_, admin := s.Admins[e.By]
	root := e.By == s.Root
	switch e.Op {
	case OpMachineRemove:
		var b MachineRemove
		if e.decode(&b) != nil {
			return false
		}
		own, member := s.Machines[e.By]
		_, there := s.Machines[b.Key]
		return root || admin || member && !there && (own.Can(MayManageOwn) || own.Can(MayAdmin))
	case OpPersonRemove:
		return root || admin
	case OpUndelegate, OpApproverKeyRemove:
		return root
	}
	return false
}

// takeHere is takeAway on e's own branch: a person goes with the machines and
// admin keys, as in applyEntry.
func (s *State) takeHere(e *Entry) {
	var b PersonRemove
	if e.Op == OpPersonRemove && e.decode(&b) == nil {
		for k, m := range s.Machines {
			if m.Person == b.Email {
				delete(s.Machines, k)
				s.Removed[k] = true
			}
		}
		for k, a := range s.Admins {
			if a.Person == b.Email {
				delete(s.Admins, k)
				s.Removed[k] = true
			}
		}
		for _, o := range s.oneShots {
			if o.person == b.Email {
				o.used = true
			}
		}
	}
	s.takeAway(e)
}

// oneName drops each machine by a name that a passed-over removal freed while
// one that had it is in: that removal shuts nobody out, and gives its name to
// nobody.
func (s *State) oneName() {
	drop := []string{}
	for k, had := range s.twins {
		if slices.ContainsFunc(had, func(h string) bool { _, in := s.Admits(h); return in }) {
			drop = append(drop, k)
		}
	}
	for _, k := range drop {
		delete(s.Machines, k)
	}
}

// takeAway applies what e, a removal of any kind, takes away; another entry
// takes nothing.
func (s *State) takeAway(e *Entry) {
	switch e.Op {
	case OpMachineRemove:
		var b MachineRemove
		if e.decode(&b) == nil {
			delete(s.Machines, b.Key)
			delete(s.Admins, b.Key)
			s.Removed[b.Key] = true
		}
	case OpUndelegate:
		var b Undelegate
		if e.decode(&b) == nil {
			delete(s.Admins, b.Key) // undelegated on any branch
			s.Undelegated[b.Key] = true
		}
	case OpPersonRemove:
		var b PersonRemove
		if e.decode(&b) == nil {
			delete(s.Persons, b.Email)
			s.RemovedPersons[b.Email] = true
		}
	case OpApproverKeyRemove:
		var b ApproverKeyRemove
		if e.decode(&b) == nil {
			delete(s.ApproverKeys, b.Key)
			s.Removed[b.Key] = true
		}
	case OpCodeCancel:
		var b CodeCancel
		if e.decode(&b) == nil {
			s.cancelCode(b.Code) // cancelled on any branch
		}
	}
}

// applyEntry checks e on s (its parent's state; parent is the parent's id and
// n, or "" for genesis) and, when e is valid there, applies it. It
// returns the revocations e makes. s is unchanged on an error.
func (s *State) applyEntry(e *Entry, parent string, n uint64, verified map[string]bool) ([]revocation, error) {
	if parent == "" {
		if e.Op != OpGenesis || e.N != 1 || e.Prev != ZeroID || e.Org != "" {
			return nil, authErr(e, "the first entry is a genesis at n 1 on the zero id")
		}
	} else if e.Op == OpGenesis || e.Prev != parent || e.N != n+1 || e.Org != s.Org {
		return nil, authErr(e, "prev, n or org does not follow entry %d", n)
	}
	// The signer's key: genesis names its own root; otherwise the log
	// bound it earlier. A removed or rotated key signs nothing.
	pub, ok := s.keys[e.By]
	var g Genesis
	if e.Op == OpGenesis {
		if err := e.decode(&g); err != nil {
			return nil, err
		}
		p, id, err := decodeKey(g.Root)
		if err != nil {
			return nil, err
		}
		pub, ok = p, id == e.By
	}
	if !ok || s.Removed[e.By] {
		return nil, authErr(e, "signer %s is no key of the log", short(e.By))
	}
	if m, mine := s.Machines[e.By]; mine && !s.sponsored(m) {
		return nil, authErr(e, "signer %s is a paired machine no live approver key vouches for", short(e.By))
	}
	if co := e.co.Cosigner; co != "" && (s.keys[co] == nil || s.Removed[co]) {
		return nil, authErr(e, "second signer %s is no key of the log", short(co))
	}
	if !verified[e.id] {
		if err := e.Verify(pub); err != nil {
			return nil, err
		}
		if err := e.VerifyCosign(s.keys[e.co.Cosigner]); err != nil {
			return nil, err
		}
		verified[e.id] = true
	}
	_, admin := s.Admins[e.By]
	root := e.By == s.Root
	rootOrAdmin := root || admin
	if e.newer {
		if !rootOrAdmin && !slices.Contains(s.Recovery, e.By) { // STOPS: nobody else stops a holder with a made-up kind
			return nil, authErr(e, "the root, an admin or a recovery key signs an entry of a later release")
		}
		return nil, errStop
	}
	if e.passed {
		if !rootOrAdmin { // PASSED: whatever it says, its signer is one of these
			return nil, authErr(e, "the root or an admin signs an entry other releases pass over")
		}
		s.Passed = append(s.Passed, Passed{N: e.N, Op: e.Op, By: e.By, At: e.At})
		return nil, nil
	}
	switch e.Op {
	case OpGenesis:
		if g.Name == "" || len(g.Recovery) != 2 {
			return nil, authErr(e, "a name and two recovery keys")
		}
		rec := make([]string, 2)
		recPub := make([]crypto.PublicKey, 2)
		for i, k := range g.Recovery {
			p, id, err := decodeKey(k)
			if err != nil {
				return nil, err
			}
			rec[i], recPub[i] = id, p
		}
		if rec[0] == rec[1] || slices.Contains(rec, e.By) {
			return nil, authErr(e, "two recovery keys, apart from the root")
		}
		if e.V == 2 {
			var b GenesisBoth
			if err := e.decode(&b); err != nil {
				return nil, err
			}
			if b.Need != need {
				return nil, authErr(e, "%d keys replace the root, not %d", need, b.Need)
			}
			s.Joint = true
		}
		s.Org, s.Name, s.Root, s.Recovery, s.Domains = e.id, g.Name, e.By, rec, slices.Clone(g.Domains)
		s.keys[e.By], s.keys[rec[0]], s.keys[rec[1]] = pub, recPub[0], recPub[1]
		s.roots[e.By] = true
		return nil, nil

	case OpRotate:
		return s.applyRotate(e)

	case OpRecoveryKeys:
		return s.applyRecoveryKeys(e)

	case OpDelegate:
		var b Delegate
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		p, id, err := decodeKey(b.Key)
		if err != nil {
			return nil, err
		}
		if !root { // an admin never delegates
			return nil, authErr(e, "only the root delegates")
		}
		if _, ok := s.Persons[b.Person]; !ok || b.Machine == "" {
			return nil, authErr(e, "the admin's person is in the log, its machine named")
		}
		if _, ok := s.Admins[id]; ok || s.Removed[id] || s.Undelegated[id] || id == s.Root || slices.Contains(s.Recovery, id) || s.oneShots[id] != nil {
			return nil, authErr(e, "key %s is an admin, a removed or undelegated key, the root, a recovery or one-shot key", short(id))
		}
		s.Admins[id], s.keys[id] = Admin{id, b.Person, b.Machine}, p
		return nil, nil

	case OpUndelegate:
		var b Undelegate
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		if !root {
			return nil, authErr(e, "only the root undelegates")
		}
		if _, ok := s.Admins[b.Key]; !ok {
			return nil, authErr(e, "%s is no admin", short(b.Key))
		}
		delete(s.Admins, b.Key)                 // undelegated
		s.Undelegated[b.Key] = true             // undelegated: never an admin again
		return []revocation{{b.Key, e.id}}, nil // undelegated: on every branch

	case OpPersonAdd:
		var b PersonAdd
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		if !rootOrAdmin {
			return nil, authErr(e, "the root or an admin adds a person")
		}
		if err := s.newPerson(b.Email); err != nil {
			return nil, authErr(e, "%v", err)
		}
		s.Persons[b.Email] = Person(b)
		return nil, nil

	case OpPersonRemove:
		var b PersonRemove
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		if _, ok := s.Persons[b.Email]; !ok {
			return nil, authErr(e, "%s is no person", b.Email)
		}
		if s.isAdminPerson(b.Email) {
			return nil, authErr(e, "%s holds an admin key: undelegate it first", b.Email)
		}
		if !rootOrAdmin {
			return nil, authErr(e, "the root or an admin removes a person")
		}
		var revs []revocation
		for _, k := range slices.Sorted(maps.Keys(s.Machines)) {
			if s.Machines[k].Person == b.Email {
				delete(s.Machines, k)
				s.Removed[k] = true
				revs = append(revs, revocation{k, e.id})
			}
		}
		for _, k := range slices.Sorted(maps.Keys(s.left)) { // LEFT: the removal of one may be refused, and this one stands
			if s.left[k] == b.Email {
				revs = append(revs, revocation{k, e.id})
			}
		}
		for _, o := range s.oneShots {
			if o.person == b.Email {
				o.used = true
			}
		}
		delete(s.Persons, b.Email)
		s.RemovedPersons[b.Email] = true
		return revs, nil

	case OpMachineAdd:
		var b MachineAdd
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		if !rootOrAdmin {
			return nil, authErr(e, "the root or an admin adds a machine")
		}
		if why := s.checkMay(e.By, b.Person, b.May); why != "" { // CodeScope.tla AddMachine
			return nil, authErr(e, "%s", why)
		}
		if err := s.addMachine(e, b.Key, b.Machine, b.Person, b.Groups, b.May, nil); err != nil {
			return nil, err
		}
		s.madeBy(b.Key, e.By, root)
		return nil, nil

	case OpMachineRemove:
		var b MachineRemove
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		m, ok := s.Machines[b.Key]
		if !ok {
			return nil, authErr(e, "%s is no machine", short(b.Key))
		}
		if why := s.checkRemove(e.By, m); why != "" { // CodeScope.tla Remove: the power the signer's own entry names
			if !s.oldRemove(e.By, m) {
				return nil, authErr(e, "%s", why)
			}
			s.oldRemoves[e.id] = true
		}
		delete(s.Machines, b.Key)
		delete(s.Admins, b.Key)
		s.Removed[b.Key] = true
		if rootOrAdmin {
			s.left[b.Key] = m.Person
		}
		if !rootOrAdmin { // MEMBER: it counts for its own additions (Log.counts)
			s.memberRemoves[e.id] = m.Entry
			if e.By == b.Key && !slices.ContainsFunc(slices.Collect(maps.Values(s.Machines)), func(o Machine) bool { return o.Person == m.Person }) { // LEFT
				s.LeftAt[m.Person] = e.at
			}
			return nil, nil // a machine's removal denies; it revokes on no other branch
		}
		return []revocation{{b.Key, e.id}}, nil

	case OpMachineMove:
		var b MachineMove
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		m, ok := s.Machines[b.Key]
		if !ok {
			return nil, authErr(e, "%s is no machine", short(b.Key))
		}
		if !root {
			return nil, authErr(e, "only the root moves a machine")
		}
		m.Groups = slices.Clone(b.Groups)
		s.Machines[b.Key] = m
		return nil, nil

	case OpInvite:
		var b Invite
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		if !rootOrAdmin {
			return nil, authErr(e, "the root or an admin invites")
		}
		if s.RemovedPersons[b.Email] || b.Email == "" {
			return nil, authErr(e, "%q %s", b.Email, staysOut)
		}
		if why := s.checkMay(e.By, b.Email, b.May); why != "" { // CodeScope.tla AddMachine
			return nil, authErr(e, "%s", why)
		}
		if err := s.addOneShot(e, b.Key, b.Expires, &oneShot{op: OpInvite, person: b.Email, guest: b.Guest, groups: slices.Clone(b.Groups), may: slices.Clone(b.May), by: e.By, byRoot: root, entry: e.id, n: e.N}); err != nil {
			return nil, err
		}
		s.codes[e.id] = s.keyOf(b.Key)
		return nil, nil

	case OpCode:
		var b Code
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		check := s.checkCode // CodeScope.tla MakeCode: a maker hands on at most what it holds
		if e.old {
			check, b.Names = s.checkOldCode, []string{"*"} // it named no name and no power
		}
		if why := check(e.By, &b); why != "" {
			return nil, authErr(e, "%s", why)
		}
		o := &oneShot{op: OpCode, person: b.Person, groups: slices.Clone(b.Groups), by: e.By, byRoot: root, byAdmin: admin,
			names: slices.Clone(b.Names), may: slices.Clone(b.May), uses: max(b.Uses, 1), entry: e.id, n: e.N, old: e.old}
		if err := s.addOneShot(e, b.Key, b.Expires, o); err != nil {
			return nil, err
		}
		s.codes[e.id] = s.keyOf(b.Key)
		return nil, nil

	case OpCodeCancel:
		var b CodeCancel
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		o := s.oneShots[s.codes[b.Code]]
		if o == nil {
			return nil, authErr(e, "%s is no code or invite of the log", short(b.Code))
		}
		if !rootOrAdmin && e.By != o.by {
			return nil, authErr(e, "its maker, the root or an admin cancels a code or an invite")
		}
		if o.cancelled {
			return nil, authErr(e, "%s %s was cancelled already", o.op, short(b.Code))
		}
		s.cancelCode(b.Code) // CodeScope.tla Cancel
		return nil, nil

	case OpJoin, OpRedeem:
		var b Join
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		o := s.oneShots[e.By]
		want := map[string]string{OpJoin: OpInvite, OpRedeem: OpCode}[e.Op]
		if o == nil || o.op != want {
			return nil, authErr(e, "signed by no %s key", want)
		}
		if e.Op == OpRedeem { // CodeScope.tla Redeem: inside the scope, a use left, not stopped, its maker covering it
			if err := s.checkRedeem(e.By, b.Machine); err != nil {
				return nil, fmt.Errorf("%w: redeem entry %d: %w", ErrAuthority, e.N, err)
			}
		} else if o.used {
			return nil, authErr(e, "the %s key was used", want)
		} else if err := s.stoppedInvite(o); err != nil { // OneShotUse.tla Takes: as a redeem's
			return nil, fmt.Errorf("%w: join entry %d: %w", ErrAuthority, e.N, err)
		}
		if err := s.checkDates(o, e.at); err != nil {
			return nil, fmt.Errorf("%w: %s entry %d: %w", ErrAuthority, e.Op, e.N, err)
		}
		var np *Person // a join's person, added with its first machine
		if e.Op == OpJoin {
			if s.RemovedPersons[o.person] {
				return nil, authErr(e, "%s %s", o.person, staysOut)
			}
			if _, ok := s.Persons[o.person]; !ok {
				np = &Person{o.person, o.guest}
			}
		}
		if err := s.addMachine(e, b.Key, b.Machine, o.person, o.groups, o.may, np); err != nil {
			return nil, err
		}
		s.madeBy(b.Key, o.by, o.byRoot)
		if e.Op == OpJoin {
			o.used = true
			return nil, nil
		}
		o.spent++ // the uses spent are the redeems on the chain
		m := s.Machines[s.keyOf(b.Key)]
		m.Code = o.entry // listed under its code
		s.Machines[m.Key] = m
		return nil, nil

	case OpApprovers:
		var b Approvers
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		if !root {
			return nil, authErr(e, "only the root names approvers")
		}
		if b.Service == "" {
			return nil, authErr(e, "no service")
		}
		s.Approvers[Place{b.Service, b.Place}] = slices.Clone(b.Persons)
		delete(s.ApproverCaps, Place{b.Service, b.Place})
		if b.MaxS > 0 {
			s.ApproverCaps[Place{b.Service, b.Place}] = time.Duration(b.MaxS) * time.Second
		}
		return nil, nil

	case OpApproverKey:
		var b ApproverKey
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		p, id, err := decodeKey(b.Key)
		if err != nil {
			return nil, err
		}
		pub, es := p.(*ecdsa.PublicKey)
		u, uerr := url.Parse(b.Origin)
		switch {
		case !root:
			return nil, authErr(e, "only the root enrols an approver key")
		case !es:
			return nil, authErr(e, "an approver key is a P-256 passkey (ES256)")
		case !validScope(b.Scope):
			return nil, authErr(e, "a scope of WHERE/SERVICE places (machine:NAME or group:NAME)")
		case b.RPID == "" && b.Origin == "": // a phone app's key: delegated for named services only
			if len(b.Scope) == 0 {
				return nil, authErr(e, "a phone app's approver key needs a scope")
			}
		case b.RPID == "" || uerr != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil:
			return nil, authErr(e, "an RP id and an https origin")
		}
		if _, ok := s.Persons[b.Person]; !ok {
			return nil, authErr(e, "%s is no person", b.Person)
		}
		if err := s.fresh(id); err != nil {
			return nil, authErr(e, "%v", err)
		}
		s.ApproverKeys[id] = Passkey{Key: id, Person: b.Person, RPID: b.RPID, Origin: b.Origin, Scope: slices.Clone(b.Scope), Pub: pub}
		return nil, nil

	case OpApproverKeyRemove:
		var b ApproverKeyRemove
		if err := e.decode(&b); err != nil {
			return nil, err
		}
		if !root {
			return nil, authErr(e, "only the root removes an approver key")
		}
		if _, ok := s.ApproverKeys[b.Key]; !ok {
			return nil, authErr(e, "%s is no approver key", short(b.Key))
		}
		if err := s.checkRemoveHow(e, b.Key, b.How); err != nil {
			return nil, err
		}
		delete(s.ApproverKeys, b.Key)
		s.Removed[b.Key] = true
		return nil, nil

	case OpPair:
		return nil, s.applyPair(e)

	case OpPairResign:
		return nil, s.applyPairResign(e)
	}
	return nil, authErr(e, "unknown op")
}

// fresh: id is no key the log has bound or removed.
func (s *State) fresh(id string) error {
	if _, ok := s.keys[id]; ok || s.Removed[id] || s.ApproverKeys[id].Key != "" {
		return fmt.Errorf("key %s is already in the log", short(id))
	}
	return nil
}

// staysOut says that a removal of a person is for good, and what to do.
const staysOut = "was removed, and a removed person stays out under that address: use another address of theirs (nfltr people invite OTHER-EMAIL)"

func (s *State) newPerson(email string) error {
	if email == "" {
		return errors.New("no email")
	}
	if s.RemovedPersons[email] {
		return fmt.Errorf("%s %s", email, staysOut)
	}
	if _, ok := s.Persons[email]; ok {
		return fmt.Errorf("%s is in the log already", email)
	}
	return nil
}

func (s *State) isAdminPerson(email string) bool {
	for _, a := range s.Admins {
		if a.Person == email {
			return true
		}
	}
	return false
}

// madeBy records who made the machine of key (Machine.By, ByRoot).
func (s *State) madeBy(key, by string, byRoot bool) {
	if _, id, err := decodeKey(key); err == nil {
		if m, ok := s.Machines[id]; ok {
			m.By, m.ByRoot = by, byRoot
			s.Machines[id] = m
		}
	}
}

// addMachine adds key for person (np: the person too, a join's) with the
// powers may, those its entry names.
func (s *State) addMachine(e *Entry, key, name, person string, groups, may []string, np *Person) error {
	p, id, err := decodeKey(key)
	if err != nil {
		return err
	}
	if _, ok := s.Persons[person]; !ok && np == nil {
		return authErr(e, "%s is no person", person)
	}
	if err := s.fresh(id); err != nil {
		return authErr(e, "%v", err)
	}
	if name == "" {
		return authErr(e, "no machine name")
	}
	if !label(name) {
		if s.strict() && !s.oddNames[name] { // NAME: strict.go
			return authErr(e, "machine name %q is not a lowercase DNS label (a-z, 0-9, -; at most 63)", name)
		}
		s.oddNames[name] = true
	}
	var had []string // the machines whose name a passed-over removal freed
	for _, m := range s.Machines {
		if m.Machine != name {
			continue
		}
		if !s.gone[m.Key] {
			return authErr(e, "machine name %s is taken", name)
		}
		had = append(had, m.Key)
	}
	if _, admin := s.Admins[e.By]; e.Op == OpMachineAdd && (admin || e.By == s.Root) { // REPLACED: the root or an admin saw them gone, and names another
		for _, k := range had {
			delete(s.Machines, k)
			delete(s.Admins, k)
			s.Removed[k] = true
		}
	} else if had != nil { // TWIN: a code or an invite of a revoked key would take a machine's place
		s.twins[id] = had
	}
	if np != nil {
		s.Persons[person] = *np
	}
	s.Machines[id] = Machine{Key: id, Machine: name, Person: person, Groups: slices.Clone(groups), May: slices.Clone(may), Entry: e.id} // NAMED: absent is none, never a default
	s.keys[id] = p
	delete(s.LeftAt, person)
	return nil
}

func (s *State) addOneShot(e *Entry, key, expires string, o *oneShot) error {
	p, id, err := decodeKey(key)
	if err != nil {
		return err
	}
	if err := s.fresh(id); err != nil {
		return authErr(e, "%v", err)
	}
	t, err := time.Parse(time.RFC3339, expires)
	if err != nil {
		return authErr(e, "expires: %v", err)
	}
	if s.strict() && t.Sub(e.at) > MaxCodeLife+MaxEntryAhead { // OWNLIFE: strict.go
		return authErr(e, "it ends at %s, more than %d days after its own date", expires, int(MaxCodeLife/(24*time.Hour)))
	}
	o.expires = t
	s.oneShots[id], s.keys[id] = o, p
	return nil
}

// keyOf is the KeyID of a body's key ("" when it is none).
func (s *State) keyOf(key string) string {
	_, id, _ := decodeKey(key)
	return id
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
