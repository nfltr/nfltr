// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// Another organisation's root, followed across its rotations
// (spec/partnerroot/PartnerRoot.tla; spec/proverif/partnerroot.pv,
// BIND:pr.*). A machine that holds another organisation (a customer's
// serving machine its vendor, a vendor's machine its customer) keeps, per
// organisation, the genesis it follows, the highest rotate position it
// took and that position's root, in PartnersFile, written before it is
// applied. It takes a rotation's record (orglog.Record: the genesis entry
// and the newest rotate entry, nothing else signed) only above the
// position it holds, whichever way the record came: the relay's root
// mailbox, a session's head exchange, a file a person carried. The root
// it held signs no part of the move. Prior art: The Update Framework's
// root rotation and rollback check (specification 5.3); first use and the
// refusal on a changed key are SSH's known hosts (RFC 4251 4.1).

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgaudit"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// PartnersFile holds what this machine keeps of other organisations'
// roots: a Partner a line, appended (orgaudit.AppendLines) before a take
// is applied, 0600. A restart reads it back; a line never lowers a
// position (PartnerRoot.tla NoRollback, Kept).
const PartnersFile = "partners.jsonl"

// confirmEvery is how much newer a confirmation must be than the one
// kept before it is written again: the file grows by a few lines a day,
// and nfltr org status is right to within it.
const confirmEvery = 6 * time.Hour

var (
	// ErrPartnerReplay: a record at or below the position this machine
	// holds for the organisation, naming another root than the one held.
	ErrPartnerReplay = errors.New("org: an older rotation of the organisation's root than the one this machine holds")
	// ErrTwoGenesis: this machine follows the organisation by its id alone
	// and was shown two member logs under it: it admits no one of it until
	// a person pins one by hand.
	ErrTwoGenesis = errors.New("org: two member logs were shown for one organisation id")
	// ErrPartnerFork: a record that parts from the one this machine holds at
	// a change of a key: only the organisation's owner can say which is
	// theirs, so a person takes it by hand.
	ErrPartnerFork = errors.New("org: the record leaves out a change of the organisation's keys that this machine holds")
	// ErrPartnerRoot: a certificate or statement under another root than
	// the one this machine holds for the organisation.
	ErrPartnerRoot = errors.New("org: not the root this machine holds for the organisation")
)

// Partner is one organisation as this machine holds it.
type Partner struct {
	ID  string `json:"id"`  // the organisation id (o-...): the hash of the genesis's root key
	Org string `json:"org"` // the genesis id of the member log followed
	// N is the rotate position held (the rotate entry's place in the
	// member log); 0: the genesis's own root, never rotated.
	N    uint64 `json:"n"`
	Root string `json:"root"` // the KeyID of the root held
	// Since is the record's own time: when its signer made the root.
	Since string `json:"since,omitempty"`
	// At is the last confirmation: the signing time of the newest record
	// or statement of Root this machine took.
	At time.Time `json:"at"`
	// Pinned: the genesis id came out of band (a grant names it, or a
	// person imported the record by hand), not from first use.
	Pinned bool `json:"pinned,omitempty"`
	// Second is another genesis id shown for ID while this machine
	// followed Org by first use: it refuses the organisation until a
	// person pins one by hand (ErrTwoGenesis).
	Second string `json:"second,omitempty"`
	// Hand: a person took this record in place of one it does not go on
	// from (ErrKeyFork's way out), so its line replaces the ones before.
	Hand bool `json:"hand,omitempty"`
	// Record is the record taken; a confirmation's line carries none.
	Record *orglog.Record `json:"record,omitempty"`
}

// Pin is what a machine was given of an organisation before any record:
// Genesis, the genesis id (a grant's VOrg; with Hand, a record a person
// carried and checked with the owner), or ID alone, the organisation id
// (nfltr access request --org), followed by first use.
type Pin struct {
	Genesis string
	ID      string
	Hand    bool
}

// Partners is a machine's PartnersFile.
type Partners struct {
	mu   sync.Mutex
	path string
	held map[string]Partner // by organisation id
	kept map[string]time.Time
	// write is the file system port (nil: orgaudit.AppendLines; a test's
	// fails or crashes it).
	write func(path string, lines []byte) error
}

// LoadPartners reads dir's PartnersFile; none is an empty one. A line
// that is no Partner is passed over (a torn last line: it was never
// taken).
func LoadPartners(dir string) (*Partners, error) {
	p := &Partners{path: filepath.Join(dir, PartnersFile)}
	return p, p.reload()
}

// MemoryPartners keeps nothing on disk: what a verifier with no directory
// holds (a test's; a restart forgets it, which PartnersFile is there to
// prevent: Identity and org/orgmachine load the file).
func MemoryPartners() *Partners {
	return &Partners{held: map[string]Partner{}, kept: map[string]time.Time{}}
}

// reload reads the file again: another process of this machine may have
// taken a rotation since. Callers hold mu, or own p alone.
func (p *Partners) reload() error {
	if p.path == "" {
		return nil
	}
	b, err := os.ReadFile(p.path) // #nosec G304 -- a file of the machine's own directory
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	held, kept := map[string]Partner{}, map[string]time.Time{}
	for line := range bytes.Lines(b) {
		var l Partner
		if json.Unmarshal(line, &l) != nil || l.ID == "" || l.Org == "" {
			continue
		}
		h, ok := held[l.ID]
		switch {
		case !ok || l.Org != h.Org:
			// A first line, or another genesis: only a line that carries
			// its record, pinned out of band, replaces a genesis followed.
			if l.Record == nil || ok && !l.Pinned {
				continue
			}
		case l.Hand && l.Pinned && l.Record != nil:
		case l.N < h.N || l.N == h.N && l.Root != h.Root: // a position never goes down
			continue
		case l.Record == nil:
			l.Record, l.Since = h.Record, h.Since
		}
		if ok && l.Org == h.Org && l.At.Before(h.At) {
			l.At = h.At
		}
		held[l.ID], kept[l.ID] = l, l.At
	}
	for id, h := range p.held { // a confirmation not yet due on disk
		if d, ok := held[id]; ok && d.Org == h.Org && d.N == h.N && h.At.After(d.At) {
			d.At = h.At
			held[id] = d
		}
	}
	p.held, p.kept = held, kept
	return nil
}

// Held is the organisation with id as this machine holds it.
func (p *Partners) Held(id string) (Partner, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	h, ok := p.held[id]
	return h, ok
}

// HeldGenesis is the organisation whose member log's genesis id is org.
func (p *Partners) HeldGenesis(org string) (Partner, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, h := range p.held {
		if h.Org == org {
			return h, true
		}
	}
	return Partner{}, false
}

// All are the organisations held, by id.
func (p *Partners) All() []Partner {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Partner, 0, len(p.held))
	for _, h := range p.held {
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b Partner) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// OrgIDOfKey is the organisation id a first root key names: the hash of
// its SPKI (org/orgpki OrgID).
func OrgIDOfKey(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return "o-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:16])), nil
}

// Take checks the record r of an organisation this machine was given as
// pin, and takes it when it is new: the first of that organisation, or a
// rotation above the position held (moved). The record is in
// PartnersFile before Take returns it: a failed write takes nothing. A
// record at the position held changes nothing; one below it, or another
// root at it, is ErrPartnerReplay. Shown another genesis than the one
// followed, a machine pinned out of band changes nothing and refuses the
// record; one that follows by first use refuses the organisation from
// then (ErrTwoGenesis) until a pin by hand.
func (p *Partners) Take(pin Pin, r orglog.Record, now time.Time) (held Partner, moved bool, err error) {
	root, err := orglog.CheckRecord(r)
	if err != nil {
		return Partner{}, false, err
	}
	id, err := OrgIDOfKey(root.First)
	if err != nil {
		return Partner{}, false, err
	}
	pinned := pin.Genesis != ""
	if pinned && root.Org != pin.Genesis { // BIND:pr.gid
		return Partner{}, false, fmt.Errorf("org: the record is of member log %s, not %s, the one this machine was given", idHead(root.Org), idHead(pin.Genesis))
	}
	if !pinned && id != pin.ID { // BIND:pr.idkey
		return Partner{}, false, fmt.Errorf("org: the record's genesis is signed by the root of organisation %s, not %s", id, pin.ID)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.reload(); err != nil {
		return Partner{}, false, err
	}
	h, ok := p.held[id]
	over := cmp.Compare(root.N, h.N) // what r holds more of the key changes than the record held
	var parts error
	if h.Record != nil && h.Org == root.Org {
		over, parts = orglog.Goes(*h.Record, r)
	}
	next := Partner{ID: id, Org: root.Org, N: root.N, Root: root.Key, Since: root.At, At: now, Pinned: pinned, Record: &r}
	switch {
	case !ok:
	case h.Org != root.Org && pinned && (pin.Hand || !h.Pinned):
		// Another genesis, given out of band: a person's pin, or a grant's
		// against one followed by first use, replaces it.
	case h.Org != root.Org && h.Pinned:
		return h, false, fmt.Errorf("%w: organisation %s; this machine was given member log %s and keeps it", ErrTwoGenesis, id, idHead(h.Org))
	case h.Org != root.Org:
		if h.Second == "" {
			h.Second, h.Record = root.Org, nil
			if err := p.append(h); err != nil {
				return Partner{}, false, err
			}
			h.Record = p.held[id].Record
			p.held[id] = h
		}
		return h, false, twoGenesis(h)
	case h.Second != "" && !pinned:
		return h, false, twoGenesis(h)
	case parts != nil:
		// The key change this machine took first stands, whatever the
		// position of another beside it (spec/rootheld/RecoveryKeys.tla Fix).
		if !pin.Hand {
			return h, false, fmt.Errorf("%w: organisation %s, position %d, held %d", ErrPartnerFork, id, root.N, h.N)
		}
		next.Hand = true
	case pin.Hand && over > 0 && root.N <= h.N:
		// BYHAND: the one held says a higher position than the owner's record,
		// which has more changes: a copy that no owner's log holds put it there.
		next.Hand = true
	case over < 0 && root.N != h.N || over > 0 && root.N < h.N || root.Key != h.Root && root.N <= h.N:
		// FEWER: also at a higher position, where a replaced key can sign a
		// copy of the change it once signed.
		return h, false, fmt.Errorf("%w: organisation %s, position %d, held %d", ErrPartnerReplay, id, root.N, h.N)
	case over == 0 || root.N == h.N: // the same keys, perhaps by the other copy of a change: the one held stays
		if !pinned || h.Pinned && h.Second == "" {
			return h, false, nil
		}
		next.At, next.N, next.Since = h.At, h.N, h.Since // the same record, now pinned out of band
		if h.Record != nil {
			next.Record = h.Record
		}
	}
	if err := p.append(next); err != nil {
		return Partner{}, false, fmt.Errorf("org: %s did not keep organisation %s's root, so it was not taken: %w", PartnersFile, id, err)
	}
	p.held[id], p.kept[id] = next, next.At
	return next, !ok || h.Org != next.Org || h.N != next.N || h.Root != next.Root, nil
}

func twoGenesis(h Partner) error {
	return fmt.Errorf("%w: organisation %s (member logs %s and %s)", ErrTwoGenesis, h.ID, idHead(h.Org), idHead(h.Second))
}

// Confirm notes a statement of organisation id's root (its KeyID) signed
// at at that this machine took: its last confirmation, kept in the file
// once it is six hours newer than the one there. Another root's, or an
// older one, changes nothing.
func (p *Partners) Confirm(id, root string, at time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	h, ok := p.held[id]
	if !ok || h.Root != root || !at.After(h.At) {
		return
	}
	h.At = at
	p.held[id] = h
	if at.Sub(p.kept[id]) < confirmEvery {
		return
	}
	line := h
	line.Record = nil
	if p.append(line) == nil { // a confirmation that is not kept is only older at the next start
		p.kept[id] = at
	}
}

// Refused is why this machine admits no one of organisation id whatever
// it presents: ErrTwoGenesis, or nil.
func (p *Partners) Refused(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if h, ok := p.held[id]; ok && h.Second != "" {
		return twoGenesis(h)
	}
	return nil
}

// CheckRoot: c is the certificate of the root this machine holds for
// organisation id (the one its record names), else ErrPartnerRoot.
func (p *Partners) CheckRoot(id string, c *x509.Certificate) error {
	h, ok := p.Held(id)
	if !ok {
		return fmt.Errorf("%w: this machine holds no record of organisation %s", ErrPartnerRoot, id)
	}
	if k, err := orglog.KeyID(c.PublicKey); err != nil || k != h.Root {
		return fmt.Errorf("%w: organisation %s, rotate position %d", ErrPartnerRoot, id, h.N)
	}
	return nil
}

// CheckCerts: root and recovery are the certificates of the root this
// machine holds for organisation id, as its record says: recovery's key
// is a recovery key of it now, and root is the certificate of the held
// root's key that the recovery key signed (a rotation; where two keys sign
// one, the certificate its entry carries) or, never rotated, that the genesis's root key signed
// itself. A certificate only
// shaped like the organisation's (another validity, other constraints,
// the same key) is refused.
func (p *Partners) CheckCerts(id string, root, recovery *x509.Certificate) error {
	if err := p.CheckRoot(id, root); err != nil {
		return err
	}
	h, _ := p.Held(id)
	at, err := orglog.CheckRecord(*h.Record)
	if err != nil {
		return err
	}
	if k, err := orglog.KeyID(recovery.PublicKey); err != nil || !slices.Contains(at.Recovery, k) {
		return fmt.Errorf("%w: the recovery certificate is not of a recovery key of organisation %s", ErrPartnerRoot, id)
	}
	if at.Joint && at.Signers != nil {
		if !at.Certifies(root) {
			return fmt.Errorf("%w: organisation %s's root certificate is not one its recovery keys signed", ErrPartnerRoot, id)
		}
		return nil
	}
	signer := recovery
	if at.Signers == nil {
		signer = root
	}
	if err := root.CheckSignatureFrom(signer); err != nil {
		return fmt.Errorf("%w: organisation %s's root certificate is not one its root or recovery key signed: %v", ErrPartnerRoot, id, err)
	}
	return nil
}

func (p *Partners) append(l Partner) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	write := p.write
	if write == nil && p.path == "" {
		return nil
	}
	if write == nil {
		write = func(path string, lines []byte) error { return orgaudit.AppendLines(orgaudit.OS, path, lines) }
	}
	return write(p.path, append(b, '\n'))
}

// idHead is the first 12 characters of an id, for a message.
func idHead(id string) string { return id[:min(len(id), 12)] }
