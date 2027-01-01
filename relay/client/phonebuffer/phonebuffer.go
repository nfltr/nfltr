// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package phonebuffer is the records by which a person's own computer keeps
// files for their phone until its app opens.
// The rules are spec/proverif/phone_buffer.pv and send's spec/PhoneBuffer.tla.
//
// The phone authorises one sender (Deposit); the sender seals each item to the
// phone and signs its envelope (Item); the computer hands an item to its
// addressee alone (Fetch, Request), and deletes it on the phone's word that it
// has all of it (Receipt). The computer never holds the key of an item the
// phone did not release.
//
// Every record is JSON. A reader takes only the one text that the writer
// makes of the same values: an unknown, repeated or missing field, a space or
// another order is ErrRecord. A signed record is its Ed25519 signature
// followed by the JSON.
package phonebuffer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"time"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
)

const (
	version = 1
	// MaxRecord bounds each record. In a JSON field it is 4,000 bytes at most,
	// so one goes into a small message to an address with no account (4 KiB).
	MaxRecord = 2900
	// KeySize is an item key's size.
	KeySize = 32

	depositDomain = "nfltr-buffer-deposit-v1\x00"
	itemDomain    = "nfltr-buffer-item-v1\x00"
	sealDomain    = "nfltr-buffer-seal-v1\x00"
	receiptDomain = "nfltr-buffer-receipt-v1\x00"
)

var (
	// ErrRecord is a record that is not one, or of a later version.
	ErrRecord = errors.New("phonebuffer: a malformed record")
	// ErrSignature is a record that the key it needs did not sign.
	ErrSignature = errors.New("phonebuffer: not signed by the key it needs")
	// ErrComputer is a computer whose key is not the one the phone named.
	ErrComputer = errors.New("phonebuffer: the computer that answered is not the one the phone named")
	// ErrNotYours is a sender or a phone that the record does not name.
	ErrNotYours = errors.New("phonebuffer: the record names another key")
	// ErrOver is an authorisation, a grant or an item whose time is over.
	ErrOver = errors.New("phonebuffer: its time is over")
	// ErrTooBig is an item over the authorisation's limit.
	ErrTooBig = errors.New("phonebuffer: too big for one item")
	// ErrKeep is an item or receipt whose word on a readable copy is not what
	// the other side was told.
	ErrKeep = errors.New("phonebuffer: not what was said about a readable copy")
	// ErrNotWhole is a receipt asked for bytes that are not the whole item.
	ErrNotWhole = errors.New("phonebuffer: not the whole item: no receipt")
	// ErrSealed is an item key that this phone cannot open.
	ErrSealed = errors.New("phonebuffer: not sealed to this phone")
)

// ID names an item: the SHA-256 of its whole signed envelope.
type ID [sha256.Size]byte

// Deposit is a phone's word that one sender may leave items for it at its
// person's computer. Only that sender's key can use it, so a copy admits
// nobody.
type Deposit struct {
	V        int               `json:"v"`
	Phone    ed25519.PublicKey `json:"phone"`    // the addressee, who signs: the key its person's computer knows it by
	Seal     []byte            `json:"seal"`     // its HPKE key, which items are sealed to
	Sender   ed25519.PublicKey `json:"sender"`   // whom it is for
	Address  string            `json:"address"`  // the computer's address for devices
	Computer []byte            `json:"computer"` // inboxgrant.Fingerprint of that address's key
	Transfer int64             `json:"transfer"` // the most bytes of one item
	Space    int64             `json:"space"`    // and of all of this sender's
	Hold     int64             `json:"hold"`     // seconds an item waits to be fetched
	Keep     bool              `json:"keep"`     // the computer keeps a readable copy: the sender is told before it sends
	Made     int64             `json:"made"`     // Unix seconds, as the next
	Expires  int64             `json:"expires"`
}

func (d Deposit) ok() bool {
	_, err := capaddr.Parse(d.Address)
	_, kerr := KEM().NewPublicKey(d.Seal)
	return d.V == version && isKey(d.Phone) && isKey(d.Sender) && kerr == nil && err == nil && len(d.Computer) == sha256.Size &&
		d.Transfer > 0 && d.Space >= d.Transfer && d.Hold > 0 && d.Hold <= math.MaxInt32 && d.Made > 0 && d.Expires > d.Made
}

// SignDeposit is d as the phone gives it out.
func SignDeposit(phone ed25519.PrivateKey, d Deposit) ([]byte, error) {
	d.V, d.Phone = version, pub(phone)
	return sign(depositDomain, phone, d)
}

// OpenDeposit is an authorisation that phone signed (BIND:pb.deposit).
func OpenDeposit(b []byte, phone ed25519.PublicKey) (Deposit, error) {
	var d Deposit
	body, err := open(b, &d)
	if err != nil {
		return Deposit{}, err
	}
	if !d.Phone.Equal(phone) || !signed(depositDomain, phone, b, body) {
		return Deposit{}, ErrSignature
	}
	return d, nil
}

// CheckComputer is the sender's check of the key that answered at d.Address
// (BIND:pb.computer).
func (d Deposit) CheckComputer(key ed25519.PublicKey) error {
	a, err := capaddr.Parse(d.Address)
	if err != nil || !isKey(key) {
		return ErrComputer
	}
	der, _ := x509.MarshalPKIXPublicKey(key) // never fails for an Ed25519 key
	if fp := inboxgrant.Fingerprint(key); !bytes.Equal(fp[:], d.Computer) || a.CheckKey(der) != nil {
		return ErrComputer
	}
	return nil
}

// Takes is the computer's check of item i from the device that proved the key
// sender in this session (BIND:pb.sender). Whether d was ended, and the space,
// are the caller's to look up.
func (d Deposit) Takes(sender ed25519.PublicKey, i Item, now time.Time) error {
	switch {
	case !d.Sender.Equal(sender) || !i.From.Equal(sender) || !i.To.Equal(d.Phone):
		return ErrNotYours
	case now.Unix() >= d.Expires || now.Unix() >= i.Expires:
		return ErrOver
	case i.Size > d.Transfer:
		return ErrTooBig
	case i.Keep != d.Keep:
		return ErrKeep
	}
	return nil
}

// Item is an item's envelope: all that the computer learns of it. Names and
// the true size are inside the sealed bytes.
type Item struct {
	V       int               `json:"v"`
	To      ed25519.PublicKey `json:"to"`      // the phone
	From    ed25519.PublicKey `json:"from"`    // the sender, who signs
	Size    int64             `json:"size"`    // of the sealed bytes
	Hash    []byte            `json:"hash"`    // the BLAKE3 of the sealed bytes, never of the file
	Expires int64             `json:"expires"` // Unix seconds
	Keep    bool              `json:"keep"`    // the sender was told of a readable copy
	Key     []byte            `json:"key"`     // the item's key, sealed to the phone
}

func (i Item) ok() bool {
	return i.V == version && isKey(i.To) && isKey(i.From) && i.Size > 0 && len(i.Hash) == 32 && i.Expires > 0 && len(i.Key) == sealedSize
}

// info is all of i but the sealed key, which is sealed for it.
func (i Item) info() []byte {
	i.Key = nil
	b, _ := json.Marshal(i) // never fails
	return append([]byte(sealDomain), b...)
}

// KEM is the phone's sealing key's: X25519 with ML-KEM-768. Its private key's
// bytes are a 32-byte seed.
func KEM() hpke.KEM { return hpke.MLKEM768X25519() }

// sealedSize is a sealed item key's: KEM's 1,120 bytes, the key and a tag.
const sealedSize = 1120 + KeySize + 16

// NewItem is the envelope of size sealed bytes with this hash for d's phone,
// under key, a fresh one for each item: a released key opens that item only.
func NewItem(from ed25519.PrivateKey, d Deposit, size int64, hash [32]byte, now time.Time, key [KeySize]byte) ([]byte, error) {
	to, err := KEM().NewPublicKey(d.Seal)
	if err != nil {
		return nil, ErrRecord
	}
	i := Item{V: version, To: d.Phone, From: pub(from), Size: size, Hash: hash[:], Expires: now.Unix() + d.Hold, Keep: d.Keep}
	if err := d.Takes(i.From, i, now); err != nil {
		return nil, err
	}
	if i.Key, err = hpke.Seal(to, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), i.info(), key[:]); err != nil {
		return nil, err
	}
	return sign(itemDomain, from, i)
}

// OpenItem is an envelope that its From signed (BIND:pb.item), and its name.
// Whether From is somebody the phone paired with is the caller's to look up.
func OpenItem(b []byte) (Item, ID, error) {
	var i Item
	body, err := open(b, &i)
	if err != nil {
		return Item{}, ID{}, err
	}
	if !signed(itemDomain, i.From, b, body) {
		return Item{}, ID{}, ErrSignature
	}
	return i, sha256.Sum256(b), nil
}

// Unseal is the item's key, for the phone that i was sealed to (BIND:pb.seal).
func (i Item) Unseal(seal hpke.PrivateKey) (key [KeySize]byte, err error) {
	b, err := hpke.Open(seal, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), i.info(), i.Key)
	if err != nil || len(b) != KeySize {
		return key, ErrSealed
	}
	return [KeySize]byte(b), nil
}

// Receipt is the phone's word that it has all of an item on its own disk. It
// ends the item at the computer, and tells the sender so.
type Receipt struct {
	V    int    `json:"v"`
	Item []byte `json:"item"` // its ID
	Kept bool   `json:"kept"` // the phone released the key: a readable copy is kept
	At   int64  `json:"at"`   // when the phone signed it, by its own clock (Unix seconds)
}

func (r Receipt) ok() bool { return r.V == version && len(r.Item) == len(ID{}) && r.At > 0 }

// SignReceipt is the phone's receipt for the item of envelope, of which it has
// size sealed bytes with this hash, every one opened and on disk: anything but
// the whole item gets none (BIND:pb.whole). kept releases it, which only an
// item whose sender was told allows.
func SignReceipt(phone ed25519.PrivateKey, envelope []byte, size int64, hash [32]byte, kept bool, now time.Time) ([]byte, error) {
	i, id, err := OpenItem(envelope)
	switch {
	case err != nil:
		return nil, err
	case !i.To.Equal(pub(phone)):
		return nil, ErrNotYours
	case size != i.Size || !bytes.Equal(hash[:], i.Hash):
		return nil, ErrNotWhole
	case kept && !i.Keep:
		return nil, ErrKeep
	}
	return sign(receiptDomain, phone, Receipt{version, id[:], kept, now.Unix()})
}

// OpenReceipt is the receipt for the item of envelope, signed by the phone it
// is for (BIND:pb.receipt). The computer deletes on it, and the sender
// believes nothing else.
func OpenReceipt(b, envelope []byte) (Receipt, error) {
	i, id, err := OpenItem(envelope)
	if err != nil {
		return Receipt{}, err
	}
	var r Receipt
	body, err := open(b, &r)
	switch {
	case err != nil:
		return Receipt{}, err
	case !signed(receiptDomain, i.To, b, body):
		return Receipt{}, ErrSignature
	case !bytes.Equal(r.Item, id[:]):
		return Receipt{}, ErrNotYours
	case r.Kept && !i.Keep:
		return Receipt{}, ErrKeep
	}
	return r, nil
}

// TypeFetch is the type of a Fetch: an inbox from before it refuses the grant
// whole.
const TypeFetch = "fetch"

// Fetch is the computer's grant to its person's phone: to list, fetch and
// confirm the items addressed to its own key, and to end what it authorised.
// Its file has the names of a grant to send.
type Fetch struct {
	ID      string            `json:"id"`
	Type    string            `json:"type"`
	Holder  string            `json:"holder"`
	Name    string            `json:"name"`
	Device  ed25519.PublicKey `json:"device"`
	Space   int64             `json:"space"` // what waits for it, in all
	Hold    int64             `json:"hold"`  // seconds an item waits at most
	Keep    bool              `json:"keep"`  // the person chose readable copies
	Made    int64             `json:"made"`  // Unix seconds, as the next two
	Expires int64             `json:"expires"`
	Revoked int64             `json:"revoked,omitempty"`
}

func (g Fetch) ok() bool {
	return g.ID != "" && g.Type == TypeFetch && g.Holder == "device" && inboxgrant.CheckName(g.Name) == nil && isKey(g.Device) &&
		g.Space > 0 && g.Hold > 0 && g.Hold <= math.MaxInt32 && g.Made > 0 && g.Expires > g.Made && g.Revoked >= 0
}

// May is whether the device that proved key in this session may list, fetch
// or confirm i (BIND:pb.fetch).
func (g Fetch) May(key ed25519.PublicKey, i Item, now time.Time) error {
	switch {
	case !g.Device.Equal(key) || !i.To.Equal(key):
		return ErrNotYours
	case g.Revoked != 0 || now.Unix() >= g.Expires:
		return ErrOver
	}
	return nil
}

// Ends is when an item that arrived at now stops waiting: the sender's time or
// the computer's, whichever is first.
func (g Fetch) Ends(i Item, now time.Time) int64 { return min(i.Expires, now.Unix()+g.Hold) }

// What a Request asks.
const (
	OpList    = "list"    // the item after Item, or the first
	OpFetch   = "fetch"   // Item's sealed bytes from From on
	OpConfirm = "confirm" // Item is on the phone: Receipt, and Key when it is kept
	OpEnd     = "end"     // Sender's authorisations made up to Until end
)

// Request is what a phone asks of its computer, after inboxgrant.Prove. The
// session is the only place an item's key goes in the clear.
type Request struct {
	V       int               `json:"v"`
	Op      string            `json:"op"`
	Item    []byte            `json:"item,omitempty"`
	From    int64             `json:"from,omitempty"`
	Receipt []byte            `json:"receipt,omitempty"`
	Key     []byte            `json:"key,omitempty"`
	Sender  ed25519.PublicKey `json:"sender,omitempty"`
	Until   int64             `json:"until,omitempty"` // Unix seconds
}

func (r Request) ok() bool {
	none := Request{V: version, Op: r.Op}
	switch r.Op {
	case OpList:
		none.Item = r.Item
	case OpFetch:
		none.Item, none.From = r.Item, r.From
	case OpConfirm:
		none.Item, none.Receipt, none.Key = r.Item, r.Receipt, r.Key
		var w Receipt
		if _, err := open(r.Receipt, &w); err != nil || !bytes.Equal(w.Item, r.Item) || w.Kept != (len(r.Key) == KeySize) || !w.Kept && len(r.Key) != 0 {
			return false
		}
	case OpEnd:
		none.Sender, none.Until = r.Sender, r.Until
		if !isKey(r.Sender) || r.Until <= 0 {
			return false
		}
	default:
		return false
	}
	named := len(r.Item) == len(ID{}) || len(r.Item) == 0 && (r.Op == OpList || r.Op == OpEnd)
	a, _ := json.Marshal(r)
	b, _ := json.Marshal(none)
	return named && r.From >= 0 && bytes.Equal(a, b) // no field of another question
}

// Ended is whether r, asked by the phone that signed d, ends d.
func (d Deposit) Ended(r Request) bool {
	return r.Op == OpEnd && d.Sender.Equal(r.Sender) && d.Made <= r.Until
}

// Listed answers OpList: one item and when it stops waiting, or nothing more.
type Listed struct {
	V    int    `json:"v"`
	Item []byte `json:"item,omitempty"` // the envelope
	Ends int64  `json:"ends,omitempty"` // Unix seconds
}

func (l Listed) ok() bool {
	if len(l.Item) == 0 {
		return l.V == version && l.Ends == 0
	}
	_, _, err := OpenItem(l.Item)
	return l.V == version && err == nil && l.Ends > 0
}

// AskMost is how many items one Asked names: the answer to them fits one record.
const AskMost = 10

// Asked is a sender's question to a computer, after its Deposit: what became of
// these items (their IDs)? The answer is a States.
type Asked struct {
	V     int      `json:"v"`
	Items [][]byte `json:"items"`
}

func (a Asked) ok() bool {
	for n, id := range a.Items {
		if len(id) != len(ID{}) || slices.ContainsFunc(a.Items[:n], func(b []byte) bool { return bytes.Equal(b, id) }) {
			return false
		}
	}
	return a.V == version && len(a.Items) > 0 && len(a.Items) <= AskMost
}

// Asks is the computer's check of a question from the device that proved the key
// sender in this session (BIND:pb.ask): d names it, and an item left under d may
// still have time. Whether d was ended is the caller's to look up.
func (d Deposit) Asks(sender ed25519.PublicKey, now time.Time) error {
	switch {
	case !d.Sender.Equal(sender):
		return ErrNotYours
	case now.Unix()-d.Hold >= d.Expires:
		return ErrOver
	}
	return nil
}

// Of is whether i is from d's sender to its phone (BIND:pb.ask): of any other
// item it is told no more than of one that never was.
func (d Deposit) Of(i Item) bool { return i.From.Equal(d.Sender) && i.To.Equal(d.Phone) }

// What became of an item (State.State). A reader takes a word that it does not
// know for StateGone (State.Is).
const (
	StateWaits   = "waits"   // it is there, until Ends
	StateFetched = "fetched" // the phone has it: Receipt says so, and nothing else does (OpenReceipt)
	StateGone    = "gone"    // it is not there, or never was; it is not said why
)

// State answers for one item.
type State struct {
	State   string `json:"state"`
	Ends    int64  `json:"ends,omitempty"` // Unix seconds
	Receipt []byte `json:"receipt,omitempty"`
}

// Is is s.State, one of the three.
func (s State) Is() string {
	if s.State == StateWaits || s.State == StateFetched {
		return s.State
	}
	return StateGone
}

func (s State) ok() bool {
	switch s.State {
	case StateWaits:
		return s.Ends > 0 && len(s.Receipt) == 0
	case StateFetched:
		return s.Ends == 0 // a receipt that is none is the sender's to refuse
	case StateGone:
		return s.Ends == 0 && len(s.Receipt) == 0
	}
	return s.State != ""
}

// States answers an Asked: one State for each item, in its order.
type States struct {
	V     int     `json:"v"`
	Items []State `json:"items"`
}

func (s States) ok() bool {
	return s.V == version && len(s.Items) > 0 && len(s.Items) <= AskMost && !slices.ContainsFunc(s.Items, func(i State) bool { return !i.ok() })
}

// record is what Encode and Decode take: the unsigned records.
type record interface {
	Fetch | Request | Listed | Asked | States
	ok() bool
}

// Encode is r's one text.
func Encode[R record](r R) ([]byte, error) { return encode(r) }

// Decode is the inverse of Encode.
func Decode[R record](b []byte) (R, error) {
	var r, none R
	if err := decode(b, &r); err != nil || !r.ok() {
		return none, ErrRecord
	}
	return r, nil
}

func encode(r interface{ ok() bool }) ([]byte, error) {
	b, err := json.Marshal(r)
	if err != nil || !r.ok() || len(b) > MaxRecord-ed25519.SignatureSize {
		return nil, ErrRecord
	}
	return b, nil
}

// decode takes only what json.Marshal makes of the same values.
func decode(b []byte, r any) error {
	if len(b) > MaxRecord-ed25519.SignatureSize || json.Unmarshal(b, r) != nil {
		return ErrRecord
	}
	if own, err := json.Marshal(r); err != nil || !bytes.Equal(own, b) {
		return ErrRecord
	}
	return nil
}

func sign(domain string, key ed25519.PrivateKey, r interface{ ok() bool }) ([]byte, error) {
	b, err := encode(r)
	if err != nil {
		return nil, err
	}
	return append(ed25519.Sign(key, append([]byte(domain), b...)), b...), nil
}

// open reads a signed record's values, which nobody vouches for yet, and
// returns the bytes that were signed.
func open[R interface{ ok() bool }](b []byte, r *R) ([]byte, error) {
	if len(b) < ed25519.SignatureSize {
		return nil, ErrRecord
	}
	body := b[ed25519.SignatureSize:]
	if decode(body, r) != nil || !(*r).ok() {
		return nil, ErrRecord
	}
	return body, nil
}

func signed(domain string, key ed25519.PublicKey, b, body []byte) bool {
	return ed25519.Verify(key, append([]byte(domain), body...), b[:ed25519.SignatureSize])
}

func isKey(k ed25519.PublicKey) bool { return len(k) == ed25519.PublicKeySize }

func pub(k ed25519.PrivateKey) ed25519.PublicKey {
	return k.Public().(ed25519.PublicKey) //nolint:forcetypeassert // an Ed25519 key's
}
