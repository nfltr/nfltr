// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package inboxd is the receiving half of an inbox: the permissions to put
// files into it, the addresses that their holders
// reach it at, with an account or without one, and
// the receive itself. Who keeps what arrived is a Book's: a computer's inbox
// (catcli), or a phone's app. It imports no command.
package inboxd

import (
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/internal/platform/filelock"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// What a grant allows when it is made with no flags.
const (
	MaxTransfer   = 50 << 30
	MaxSpace      = 100 << 30
	MaxSenders    = 2
	MaxRelayDay   = 4 << 30
	GrantLinkLife = 30 * 24 * time.Hour
	GrantDevLife  = 365 * 24 * time.Hour

	grantTold    = 30 * 24 * time.Hour // how long a grant that ended is still answered, at most
	grantEntries = 100_000             // files and directories in one transfer
	GrantPart    = xfer.StageLife      // how long a cut transfer is kept for its sender, and an answer
	GrantDoors   = 20                  // addresses served at once: each is an agent of its own at the relay
)

// The two holders of a grant, and its one type. A reader refuses a grant of
// another type or holder whole.
const (
	HolderLink   = "link"
	HolderDevice = "device"
	grantPut     = "put"
)

// Grant is one permission to put files into the inbox, in
// <dir>/g<n>.grant. It names nothing else a holder may do: a holder never
// reads (send/spec/InboxGrant.tla).
type Grant struct {
	ID       string            `json:"id"`
	Type     string            `json:"type"`
	Holder   string            `json:"holder"`
	Name     string            `json:"name"`
	Address  string            `json:"address,omitempty"` // a link's, a secret
	Key      []byte            `json:"key,omitempty"`     // its Ed25519 seed, a secret
	Device   ed25519.PublicKey `json:"device,omitempty"`  // the paired device's key
	Kind     string            `json:"kind,omitempty"`    // what that device is (inboxgrant.KindOf)
	Back     string            `json:"back,omitempty"`    // the address it takes files at, a secret ("": this machine cannot send to it)
	Door     string            `json:"door,omitempty"`    // with Back: the door whose key it knows this machine by
	Transfer int64             `json:"transfer"`
	Space    int64             `json:"space"`
	Senders  int               `json:"senders"`
	RelayDay int64             `json:"relay_day"`
	Made     int64             `json:"made"` // Unix seconds, as the next two
	Expires  int64             `json:"expires"`
	Revoked  int64             `json:"revoked,omitempty"`
	// Buffer is the word of the phone that this is for on its person's own
	// computer, which takes files for it while Ferryit is closed there
	// (phonebuffer.Deposit).
	Buffer []byte `json:"buffer,omitempty"`
	// Asks is Back and its Door once the device switched this machine off: to ask
	// it there whether it removed this machine since, and never to send to it
	// (send/spec/InboxPair.tla AskOff).
	Asks  *Asks `json:"asks,omitempty"`
	There bool  `json:"there,omitempty"` // the device ended it, and its owner here was not told yet
	// Off, of one that is Revoked: its device was switched off and the pairing
	// stands, so it reads another word than that of a removal.
	Off bool `json:"off,omitempty"`
}

// Asks is where a device that switched this machine off still answers.
type Asks struct {
	Back string `json:"back"`
	Door string `json:"door"`
}

// The words of a refusal (xfer.Answer.Refused).
const (
	RefusedRevoked   = anoncli.InboxRevoked
	RefusedExpired   = anoncli.InboxExpired
	RefusedNotPaired = anoncli.InboxNotPaired
	RefusedOff       = anoncli.InboxOff
	RefusedTooBig    = "too_big"
	RefusedFull      = "full"
	RefusedBusy      = "busy"
	RefusedRelay     = "relay_spent"
)

// Over is why g takes nothing at now; nil: it does.
func (g Grant) Over(now time.Time) *xfer.Refusal {
	again := "a new link"
	if g.Holder == HolderDevice {
		again = "a new pairing (nfltr inbox pair, there)"
	}
	switch {
	case g.Off:
		return &xfer.Refusal{Word: RefusedOff, Message: "that device does not let this machine send to it now. Its owner can switch it on there, in My devices"}
	case g.Revoked != 0:
		return &xfer.Refusal{Word: RefusedRevoked, Message: "the owner of this inbox ended this permission to send. Ask them for " + again}
	case now.Unix() >= g.Expires:
		return &xfer.Refusal{Word: RefusedExpired, Message: "this permission to send was good until " + time.Unix(g.Expires, 0).UTC().Format("2006-01-02 15:04 MST") + ". Ask the owner of the inbox for " + again}
	}
	return nil
}

// answered is whether g's address is served at now: while it is good, and for
// a while after its end, so that its holder reads why.
func (g Grant) answered(now time.Time) bool {
	end := time.Unix(g.Expires, 0)
	if g.Revoked != 0 {
		return now.Before(end) && now.Before(time.Unix(g.Revoked, 0).Add(grantTold))
	}
	return now.Before(end.Add(grantTold))
}

// Awaited is whether a device may still ask at its address: one whose grant is
// good, or ended so lately that it is told so.
func (s Grants) Awaited(now time.Time) bool {
	return slices.ContainsFunc(s.All(), func(g Grant) bool { return g.Holder == HolderDevice && g.answered(now) })
}

// Label is g for the owner: its id and whose it is.
func (g Grant) Label() string { return g.ID + " " + g.Name }

// Folder is the directory of g's transfers inside the inbox.
func (g Grant) Folder() string {
	n := strings.Map(func(r rune) rune {
		if strings.ContainsRune(`/\:*?"<>|`, r) {
			return '_'
		}
		return r
	}, g.Label())
	return strings.TrimRight(n, ". ")
}

// Grants are the grants of an inbox, beside its items: g<n>.grant (written by
// commands), g<n>.state (by nfltr up), g<n>.lock, held by who changes or
// reads-to-act on either.
type Grants struct{ Dir string }

func (s Grants) Path(id, ext string) string { return filepath.Join(s.Dir, id+ext) }

// IsGrantID is whether s is written as a grant's id: g and a number.
func IsGrantID(s string) bool {
	n, ok := strings.CutPrefix(s, "g")
	v, err := strconv.Atoi(n)
	return ok && err == nil && v > 0 && strconv.Itoa(v) == n
}

// Lock holds a name's lock until the returned unlock.
func (s Grants) Lock(name string) (func(), error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory, owner only
		return nil, err
	}
	return filelock.Lock(s.Path(name, ".lock"))
}

func (s Grants) Write(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return atomicfile.Write(path, b, 0o600)
}

func ReadJSON(path string, v any) error {
	b, err := os.ReadFile(path) // #nosec G304 -- beside this user's config
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

var ErrNoGrant = errors.New("no such link or device")

// Read is grant id. One of a type this nfltr does not know is an error, never
// a grant with some of its rules.
func (s Grants) Read(id string) (g Grant, err error) {
	if !IsGrantID(id) {
		return Grant{}, ErrNoGrant
	}
	b, err := os.ReadFile(s.Path(id, ".grant")) // #nosec G304 -- beside this user's config
	if errors.Is(err, fs.ErrNotExist) {
		return Grant{}, ErrNoGrant
	}
	if err != nil {
		return Grant{}, err
	}
	if err := json.Unmarshal(b, &g); err != nil {
		return Grant{}, fmt.Errorf("%s: %w", s.Path(id, ".grant"), err)
	}
	ok := g.ID == id && g.Type == grantPut && inboxgrant.CheckName(g.Name) == nil && g.Transfer > 0 && g.Space > 0 && g.Senders > 0 && g.RelayDay >= 0
	switch g.Holder {
	case HolderLink:
		ok = ok && g.Address != ""
	case HolderDevice:
		ok = ok && len(g.Device) == ed25519.PublicKeySize
	default:
		ok = false
	}
	if !ok {
		return Grant{}, fmt.Errorf("%s is a permission this nfltr does not know: update it (nfltr update)", id)
	}
	return g, nil
}

// All are the grants, by their number. One that cannot be read is left out: it
// grants nothing.
func (s Grants) All() (gs []Grant) {
	es, _ := os.ReadDir(s.Dir)
	for _, e := range es {
		if id, ok := strings.CutSuffix(e.Name(), ".grant"); ok {
			if g, err := s.Read(id); err == nil {
				gs = append(gs, g)
			}
		}
	}
	slices.SortFunc(gs, func(a, b Grant) int { return cmp.Compare(grantNumber(a.ID), grantNumber(b.ID)) })
	return gs
}

func grantNumber(id string) int { n, _ := strconv.Atoi(strings.TrimPrefix(id, "g")); return n }

// Make stores g under the next number, which is never given again.
func (s Grants) Make(g Grant, now time.Time) (Grant, error) {
	unlock, err := s.Lock("grants")
	if err != nil {
		return Grant{}, err
	}
	defer unlock()
	g.ID, g.Type, g.Made = s.next(), grantPut, now.Unix()
	return g, s.Write(s.Path(g.ID, ".grant"), g)
}

// next is the id of the next grant, of any type; under the lock "grants".
func (s Grants) next() string {
	last := 0
	es, _ := os.ReadDir(s.Dir)
	for _, e := range es {
		if id, ok := strings.CutSuffix(e.Name(), ".grant"); ok && IsGrantID(id) {
			last = max(last, grantNumber(id))
		}
	}
	return "g" + strconv.Itoa(last+1)
}

// Revoke ends grant id. It returns once that is on disk, and waits for files
// that are being put in place at that moment: none is after it
// (send/spec/InboxGrant.tla Revoke, NoneLands). was: it had ended before.
func (s Grants) Revoke(id string, now time.Time) (g Grant, was bool, err error) {
	return s.revoke(id, now, func(*Grant) {})
}

// SwitchOff is Revoke of a device that stays paired (Grant.Off).
func (s Grants) SwitchOff(id string, now time.Time) error {
	_, _, err := s.revoke(id, now, func(g *Grant) { g.Off = true })
	return err
}

// Removed has the device of key, once switched off, read that the pairing ended.
func (s Grants) Removed(key ed25519.PublicKey) error {
	for _, g := range s.All() {
		if !g.Off || !key.Equal(g.Device) {
			continue
		}
		done, err := s.Lock(g.ID)
		if err != nil {
			return err
		}
		g.Off = false // nothing else writes a grant that ended
		err = s.Write(s.Path(g.ID, ".grant"), g)
		done()
		if err != nil {
			return err
		}
	}
	return nil
}

// EndedThere is Revoke on the word of the device, whose owner ended the pairing
// on it: the owner here is still to be told (Grant.There).
func (s Grants) EndedThere(id string, now time.Time) error {
	_, _, err := s.revoke(id, now, func(g *Grant) { g.There = true })
	return err
}

// Told notes that the owner here knows of EndedThere.
func (s Grants) Told(id string) error {
	done, err := s.Lock(id)
	if err != nil {
		return err
	}
	defer done()
	g, err := s.Read(id)
	if err != nil || !g.There {
		return err
	}
	g.There = false
	return s.Write(s.Path(id, ".grant"), g)
}

func (s Grants) revoke(id string, now time.Time, how func(*Grant)) (g Grant, was bool, err error) {
	if g, err = s.Read(id); err != nil {
		return Grant{}, false, err
	}
	unlock, err := s.Lock(id)
	if err != nil {
		return Grant{}, false, err
	}
	defer unlock()
	if g, err = s.Read(id); err != nil || g.Revoked != 0 {
		return g, err == nil, err
	}
	how(&g)
	g.Revoked, g.Back, g.Door, g.Asks = now.Unix(), "", "", nil // the other direction ends with it (send/spec/InboxPair.tla keeps-way)
	return g, false, s.Write(s.Path(id, ".grant"), g)
}

// Keep writes what f makes of grant id, unless it is over.
func (s Grants) Keep(id string, now time.Time, f func(*Grant)) (Grant, error) {
	done, err := s.Lock(id)
	if err != nil {
		return Grant{}, err
	}
	defer done()
	g, err := s.Read(id)
	if err != nil {
		return g, err
	}
	if why := g.Over(now); why != nil {
		return g, why
	}
	f(&g)
	return g, s.Write(s.Path(id, ".grant"), g)
}

// To is what sending to the device of g takes: its address, and the key of the
// door that it knows this machine by, which is this machine's one identity.
func (s Grants) To(g Grant) (push.Grant, error) {
	var d Door
	if g.Back == "" || g.Door != ParkedDoor && g.Door != DevicesDoor {
		return push.Grant{}, ErrNoWay
	}
	if err := ReadJSON(s.Path(g.Door, ".door"), &d); err != nil {
		return push.Grant{}, err
	}
	a, err := capaddr.Parse(g.Back)
	if err != nil {
		return push.Grant{}, err
	}
	if len(d.Key) != ed25519.SeedSize {
		return push.Grant{}, errors.New("the key of the address for devices is not one")
	}
	return push.Grant{Address: a, Device: ed25519.NewKeyFromSeed(d.Key), Secret: push.Secret(d.Key).Transfers()}, nil
}

// ToAsk is To for a question alone: also of a device that switched this machine off.
func (s Grants) ToAsk(g Grant) (push.Grant, error) {
	if g.Back == "" && g.Asks != nil {
		g.Back, g.Door = g.Asks.Back, g.Asks.Door
	}
	return s.To(g)
}

// ErrNoWay is a device that this machine cannot send to: it did not say that it
// takes files from here.
var ErrNoWay = errors.New("that device does not let this machine send to it")

// Door is an address the inbox answers at: the one all paired devices share
// (devices' own file), or a link's.
type Door struct {
	Address string `json:"address"`
	Key     []byte `json:"key"`            // its Ed25519 seed, a secret
	Made    int64  `json:"made,omitempty"` // Unix seconds; parkedDoor's alone
}

func (d Door) Listener() (*nf1.Listener, error) {
	return ListenerOf(d.Address, d.Key)
}

func (d Door) public() ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(d.Key).Public().(ed25519.PublicKey) //nolint:forcetypeassert // an Ed25519 key's; Listener refused another length
}

func NewDoor(relay string) (Door, error) {
	l, key, err := nf1.Mint(relay)
	if err != nil {
		return Door{}, err
	}
	addr, err := capaddr.Format(l.Address())
	return Door{Address: addr, Key: key.Seed()}, err
}

const DevicesDoor = "devices"

// Devices is the address for paired devices, made on first use for relay
// (relay "": only read).
func (s Grants) Devices(relay string) (d Door, err error) {
	path := s.Path(DevicesDoor, ".door")
	b, err := os.ReadFile(path) // #nosec G304 -- beside this user's config
	if err == nil {
		return d, json.Unmarshal(b, &d)
	}
	if relay == "" || !errors.Is(err, fs.ErrNotExist) {
		return Door{}, err
	}
	unlock, err := s.Lock("grants")
	if err != nil {
		return Door{}, err
	}
	defer unlock()
	if b, err := os.ReadFile(path); err == nil { // #nosec G304 -- another command made it meanwhile
		return d, json.Unmarshal(b, &d)
	}
	if d, err = NewDoor(relay); err != nil {
		return Door{}, err
	}
	return d, s.Write(path, d)
}

// device is the grant of the device with key: the newest that is good, else
// the newest that ended.
func (s Grants) device(key ed25519.PublicKey, now time.Time) (g Grant, ok bool) {
	for _, x := range s.All() {
		if x.Holder == HolderDevice && x.Device.Equal(key) && (!ok || x.Over(now) == nil || g.Over(now) != nil) {
			g, ok = x, true
		}
	}
	return g, ok
}

// grantState is what the inbox keeps of a grant's use, in g<n>.state. It is
// written before what it counts happens, so after a restart it may count too
// much, never too little (send/spec/InboxGrant.tla).
type grantState struct {
	Day       int64                     `json:"day"`     // UTC days since 1970
	Relayed   int64                     `json:"relayed"` // bytes through the relay that day, set aside ahead
	Transfers map[string]*grantTransfer `json:"transfers"`
}

// grantTransfer is a transfer the grant admitted, by its id.
type grantTransfer struct {
	Folder string `json:"folder"`
	Set    int64  `json:"set"` // the space set aside for it
	At     int64  `json:"at"`  // when it was last begun, or landed: Unix seconds
	Landed bool   `json:"landed,omitempty"`
	Files  int    `json:"files"`
	Bytes  int64  `json:"bytes"`
	Hash   string `json:"hash"`
	// Of an item that a computer kept for this phone (landItem): it is that item's
	// name, so it is never put in place again, and it is known until Until.
	Item  bool  `json:"item,omitempty"`
	Until int64 `json:"until,omitempty"` // Unix seconds
	// Same names the files by their paths and what is in them: the same files
	// may come by themselves and as an item.
	Same string `json:"same,omitempty"`
}

// sameFiles is grantTransfer.Same of m.
func sameFiles(m xfer.Manifest) string {
	var all []string
	for _, e := range m.Entries {
		all = append(all, fmt.Sprintf("%q %t %d %s", e.Path, e.Dir, e.Size, e.BLAKE3))
	}
	slices.Sort(all)
	sum := sha256.Sum256([]byte(strings.Join(all, "\n")))
	return hex.EncodeToString(sum[:])
}

func (s Grants) State(id string) (st grantState, err error) {
	b, err := os.ReadFile(s.Path(id, ".state")) // #nosec G304 -- beside this user's config
	if err == nil {
		err = json.Unmarshal(b, &st)
	} else if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if st.Transfers == nil {
		st.Transfers = map[string]*grantTransfer{}
	}
	return st, err // a state that cannot be read counts nothing: its grant admits nothing
}

// transferKey is a transfer's name in the state.
func transferKey(id [16]byte) string { return hex.EncodeToString(id[:]) }

// receiptID is the inbox's name for a transfer of grant id in folder: its
// last word.
func receiptID(id, folder string) string {
	return id + "-" + folder[strings.LastIndexByte(folder, ' ')+1:]
}

const Block = 4 << 10

// spaceOf is what m takes on a disk, in whole blocks: a million empty files
// are not free.
func spaceOf(m xfer.Manifest) (n int64) {
	for _, e := range m.Entries {
		n += OnDisk(e.Size)
	}
	return n
}

func OnDisk(size int64) int64 { return max(size+Block-1, Block) / Block * Block }

// Held is what grant g has in the inbox at pl: the files that are in its
// folder now, and all that is set aside for its transfers that did not land,
// but for the one named skip.
func (st grantState) Held(pl Place, g Grant, skip string) (n int64, err error) {
	parts := map[string]bool{}
	for k, t := range st.Transfers {
		if !t.Landed {
			parts[t.Folder] = true
			if k != skip {
				n += t.Set
			}
		}
	}
	files, err := pl.Held(g.Folder(), parts)
	return n + files, err
}

// Settle notes the transfers whose files are in place though a process ended
// before it said so. It runs before anybody takes the files out: then their
// place no longer shows that they came.
func (s Grants) Settle(root string) {
	for _, g := range s.All() {
		unlock, err := s.Lock(g.ID)
		if err != nil {
			continue
		}
		st, err := s.State(g.ID)
		changed := false
		for _, t := range st.Transfers {
			if !t.Landed && PlaceOf(root, s.Dir).Placed(g.Folder(), t.Folder) {
				t.Landed, changed = true, true
			}
		}
		if err == nil && changed {
			_ = s.Write(s.Path(g.ID, ".state"), st)
		}
		unlock()
	}
}
