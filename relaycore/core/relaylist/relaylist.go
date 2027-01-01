// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package relaylist is the signed list of share relays: each relay's id
// (a share code number's last CodeRelayDigits digits), https URL, region,
// weight and identity key pin, with a seq, an epoch and an expiry, signed by a
// fleet key that an offline root key delegates to. The signing tool and
// every client run the same Parse, so a list that is signed is a list
// clients accept. Ed25519 (RFC 8032) over domain-separated messages (as
// signify); seq, epoch and expiry against rollback, replay and freeze
// (TUF's timestamp role; spec/RelayList.tla).
// Standard library only.
package relaylist

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/pluspass"
)

// The published file is two signed parts (TUF's root -> targets
// delegation, without its roles; RFC 8032 Ed25519 over domain-separated
// bytes, as signify): the OFFLINE ROOT key (pinned in apps) signs only a
// Delegation naming the FLEET key, an epoch and an expiry; the fleet key
// (on the unattended controllers) signs the List with the same epoch, a
// seq that never goes back, and its own expiry. Rotation: the root signs a
// delegation of a higher epoch; a client that saw it never takes an older
// epoch's list again (Accept, spec/RelayList.tla).
const (
	DelegationDomain = "nfltr-relay-delegation-v2\n"
	Domain           = "nfltr-relay-list-v2\n"
)

// MaxID bounds a relay id (six digits).
const MaxID = 999999

// MaxCodeRelayDigits bounds CodeRelayDigits (MaxID's six digits).
const MaxCodeRelayDigits = 6

// MaxChannel bounds a share code's channel (six digits).
const MaxChannel = 999999

// MaxWeight bounds a relay's weight.
const MaxWeight = 1000

// Relay is one share relay.
type Relay struct {
	ID     int    `json:"id"`     // a code number's relay suffix, 1..MaxID, fits CodeRelayDigits
	URL    string `json:"url"`    // https://host[:port], nothing else
	Region string `json:"region"` // senders pick within their nearest region
	Weight int    `json:"weight"` // 0: never picked for a new share, still resolved
	// STUN is the UDP port on the relay's host that answers STUN Binding
	// requests (RFC 8489; core/stunserve), the only STUN a
	// share's WebRTC path asks; 0: none (host candidates only). It is the
	// URL's port (Parse): the relay answers STUN on that port's UDP socket,
	// beside its QUIC. A client older than the field ignores it.
	STUN int `json:"stun,omitempty"`
	// Chain is the UDP port on the relay's host where other listed relays
	// open relay-to-relay legs (core/relaychain, QUIC; the relay proves
	// Pin there); 0: the relay takes no part in chaining, and a client
	// claims a code of another relay through it never (FeatureChain's
	// advertisement in the list).
	Chain int `json:"chain,omitempty"`
	// Pin is the relay's identity key: base64 of an Ed25519 public key
	// (RFC 8032) made on the relay at install and kept for its life,
	// whatever its certificates (ACME renews them, one per name). The
	// relay proves it on every TLS connection by signing the connection's
	// exporter (Prove; RFC 5705, RFC 8446 7.5, as RFC 9266's tls-exporter
	// binding), so an address or name now pointing elsewhere, even with a
	// valid certificate, is refused (CheckProof), and a man in the middle
	// cannot pass the relay's proof on (its connection has another
	// exporter). Relays prove the same key to each other on a chain leg
	// (RoleChain).
	Pin string `json:"pin"`
}

// ChainAddr is r's relay-to-relay leg address as host:port (UDP), ""
// when r takes no part in chaining.
func (r Relay) ChainAddr() string {
	if r.Chain == 0 {
		return ""
	}
	u, _ := url.Parse(r.URL) // validated by Parse
	return net.JoinHostPort(u.Hostname(), strconv.Itoa(r.Chain))
}

// STUNAddr is r's STUN server as host:port, "" without one.
func (r Relay) STUNAddr() string {
	if r.STUN == 0 {
		return ""
	}
	u, _ := url.Parse(r.URL) // validated by Parse
	return net.JoinHostPort(u.Hostname(), strconv.Itoa(r.STUN))
}

// Host is r's host[:port], as the share client dials it.
func (r Relay) Host() string {
	u, _ := url.Parse(r.URL) // validated by Parse
	return u.Host
}

// ProofHeader carries a relay's proof of its identity key on an HTTP
// response (and a relay's request on a chain leg).
const ProofHeader = "Nfltr-Relay-Proof"

// The exporter's label (RFC 5705: "EXPORTER-" for an unregistered one)
// and the roles its context names: RoleRelay is the relay a client (or a
// relay on a chain leg) connected to; RoleChain the relay that dialed it
// on a chain leg. A proof of one role never verifies as the other's.
const (
	proofLabel = "EXPORTER-nfltr-relay-proof-v1"
	RoleRelay  = "relay"
	RoleChain  = "chain"
)

// ErrPin is a relay that did not prove its listed identity key on the
// connection.
type ErrPin struct{ Relay string }

// Error says which relay failed its proof and that nothing was sent to it.
func (e ErrPin) Error() string {
	return "the relay at " + e.Relay + " did not prove the identity key the signed relay list pins for it (an address or name now pointing elsewhere); nothing was sent to it"
}

// exporter is cs's keying material for role (TLS 1.3, or 1.2 with
// extended master secret; else an error: no binding).
func exporter(cs *tls.ConnectionState, role string) ([]byte, error) {
	if cs == nil {
		return nil, errors.New("no TLS connection")
	}
	return cs.ExportKeyingMaterial(proofLabel, []byte(role), 32)
}

// Prove is id's proof for the connection cs in role (ProofHeader's value).
func Prove(id ed25519.PrivateKey, cs *tls.ConnectionState, role string) (string, error) {
	ekm, err := exporter(cs, role)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(id, ekm)), nil
}

// CheckProof is nil when proof is pin's key's proof for cs in role, else
// ErrPin naming host.
func CheckProof(pin, host string, cs *tls.ConnectionState, role, proof string) error {
	k, err := base64.StdEncoding.DecodeString(pin)
	if err != nil || len(k) != ed25519.PublicKeySize {
		return ErrPin{host}
	}
	sig, err := base64.StdEncoding.DecodeString(proof)
	if err != nil {
		return ErrPin{host}
	}
	ekm, err := exporter(cs, role)
	if err != nil || !ed25519.Verify(k, ekm, sig) {
		return ErrPin{host}
	}
	return nil
}

// PinOf is id's pin (Relay.Pin's form).
func PinOf(id ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(id) }

// Delegation is the root's statement that FleetKey signs the lists of
// Epoch until Expires.
type Delegation struct {
	FleetKey ed25519.PublicKey `json:"fleet_key"`
	Epoch    int64             `json:"epoch"`
	Expires  time.Time         `json:"expires"`
}

// List is the relay list.
type List struct {
	Seq     int64     `json:"seq"`     // the fleet's signing count (unix seconds); never goes back within an epoch
	Epoch   int64     `json:"epoch"`   // its delegation's epoch
	Expires time.Time `json:"expires"` // a fetched list is not taken from then on
	Relays  []Relay   `json:"relays"`
	// CodeRelayDigits is how many trailing digits of a share code's
	// number name its relay; the digits before them are the relay's
	// channel (22503-memory-toast-beyond with 2: channel 225 at relay 3).
	// Every relay id fits it. Past 10^CodeRelayDigits-1 relays the list is
	// signed with one digit more: apps follow the list, not a constant.
	CodeRelayDigits int `json:"code_relay_digits"`
	// PrevCodeRelayDigits is the length before the last change, named for
	// one code lifetime after it (0: none): a receiver tries
	// CodeRelayDigits first, then this (Resolve).
	PrevCodeRelayDigits int `json:"prev_code_relay_digits,omitempty"`
	// PlusKeys are the Plus pass issuer's published keys (core/pluspass):
	// the client takes the issuer's answer only under one of them, and each
	// relay reads the same entries (nf1.anon.plus_keys). Its own key per
	// tier and epoch for everyone: one key a buyer alone got would link
	// that buyer's passes.
	PlusKeys []pluspass.Key `json:"plus_keys,omitempty"`
	// MinAppWire retires old share wires (0 or absent: none): an app whose
	// wire range tops out below it shows update-required before it opens
	// or claims (anonshare.Client.MinWire), and each relay refuses it
	// (anonshare.Rendezvous.MinWire).
	MinAppWire int `json:"min_app_wire,omitempty"`
	// Off are the features every client leaves off (the names below): a
	// feature found bad after a release is stopped from here, as no store
	// takes a release back within the day. A client reads it once per share,
	// as the share starts. It only ever turns off, and nothing that protects
	// a share has a name. A name a client does not know is nothing to it.
	Off []string `json:"off,omitempty"`
}

// The features List.Off can name.
const (
	// FeatureLocalNetwork is a share between two devices on one network with
	// no relay: off, a share that reaches no relay fails, and a code of such
	// a share is read as one of a newer version.
	FeatureLocalNetwork = "local-network"
	// FeatureCopyBehind is a receive that tells its app what it can copy on
	// while the rest arrives: off, the app copies each file once all came.
	FeatureCopyBehind = "copy-behind"
)

// Features are the names List.Off can hold: a signer refuses any other.
func Features() []string { return []string{FeatureLocalNetwork, FeatureCopyBehind} }

// IsOff is whether l turns feature off.
func (l List) IsOff(feature string) bool { return slices.Contains(l.Off, feature) }

// part is one signed part of the published file: its bytes and their
// signature (both base64 in JSON).
type part struct {
	Body []byte `json:"body"`
	Sig  []byte `json:"sig"`
}

// file is the published file.
type file struct {
	Delegation part `json:"delegation"`
	List       part `json:"list"`
}

// ErrSignature is a file whose delegation the pinned root did not sign,
// or whose list the delegated fleet key did not sign for its epoch.
var ErrSignature = errors.New("the relay list is not signed under a pinned root key")

func signed(domain string, body []byte) []byte { return append([]byte(domain), body...) }

// Parse reads and validates a list. Fields this version does not know
// (top level or in a relay) are ignored, so a later signer can add one
// without every pinned client refusing the list; Verify checks the
// signature over the raw bytes, unknown fields included, before Parse.
func Parse(b []byte) (List, error) {
	var l List
	d := json.NewDecoder(bytes.NewReader(b))
	if err := d.Decode(&l); err != nil {
		return List{}, fmt.Errorf("the relay list is not valid JSON of the list format: %w", err)
	}
	return l, l.Validate()
}

// ParseDelegation reads and validates a delegation (unknown fields
// ignored, as Parse).
func ParseDelegation(b []byte) (Delegation, error) {
	var d Delegation
	if err := json.Unmarshal(b, &d); err != nil {
		return Delegation{}, fmt.Errorf("the relay list delegation is not valid JSON of the delegation format: %w", err)
	}
	switch {
	case len(d.FleetKey) != ed25519.PublicKeySize:
		return Delegation{}, errors.New("the relay list delegation names no Ed25519 fleet key")
	case d.Epoch <= 0:
		return Delegation{}, errors.New("the relay list delegation has no epoch")
	case d.Expires.IsZero():
		return Delegation{}, errors.New("the relay list delegation has no expiry")
	}
	return d, nil
}

// Validate checks every rule a client relies on.
func (l List) Validate() error {
	if l.Seq <= 0 {
		return errors.New("the relay list has no seq")
	}
	if l.Epoch <= 0 {
		return errors.New("the relay list has no epoch")
	}
	if l.Expires.IsZero() {
		return errors.New("the relay list has no expiry")
	}
	if l.CodeRelayDigits < 1 || l.CodeRelayDigits > MaxCodeRelayDigits {
		return fmt.Errorf("the relay list's code_relay_digits %d is not 1..%d", l.CodeRelayDigits, MaxCodeRelayDigits)
	}
	if l.PrevCodeRelayDigits < 0 || l.PrevCodeRelayDigits > MaxCodeRelayDigits || l.PrevCodeRelayDigits == l.CodeRelayDigits {
		return fmt.Errorf("the relay list's prev_code_relay_digits %d is not 0 (none) or 1..%d other than code_relay_digits", l.PrevCodeRelayDigits, MaxCodeRelayDigits)
	}
	ids := map[int]bool{}
	open := false
	for _, r := range l.Relays {
		if r.ID < 1 || r.ID > MaxID {
			return fmt.Errorf("relay id %d is not 1..%d", r.ID, MaxID)
		}
		if len(strconv.Itoa(r.ID)) > l.CodeRelayDigits {
			return fmt.Errorf("relay id %d does not fit code_relay_digits %d: sign the list with more digits", r.ID, l.CodeRelayDigits)
		}
		if r.ID == Nines(l.CodeRelayDigits) {
			return fmt.Errorf("relay id %d is reserved at code_relay_digits %d: it names the relay a client is configured with (a relay on no list); give the relay another id", r.ID, l.CodeRelayDigits)
		}
		if ids[r.ID] {
			return fmt.Errorf("relay id %d is listed twice", r.ID)
		}
		ids[r.ID] = true
		u, err := url.Parse(r.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" ||
			(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return fmt.Errorf("relay %d: url %q is not https://host[:port]", r.ID, r.URL)
		}
		if r.Region == "" {
			return fmt.Errorf("relay %d has no region", r.ID)
		}
		if r.Weight < 0 || r.Weight > MaxWeight {
			return fmt.Errorf("relay %d: weight %d is not 0..%d", r.ID, r.Weight, MaxWeight)
		}
		if r.STUN != 0 && strconv.Itoa(r.STUN) != cmp.Or(u.Port(), "443") {
			return fmt.Errorf("relay %d: stun port %d is not its url's port: the relay answers STUN on its share port's UDP (0: none)", r.ID, r.STUN)
		}
		if r.Chain < 0 || r.Chain > 65535 {
			return fmt.Errorf("relay %d: chain port %d is not 0..65535", r.ID, r.Chain)
		}
		if p, err := base64.StdEncoding.DecodeString(r.Pin); err != nil || len(p) != ed25519.PublicKeySize {
			return fmt.Errorf("relay %d (%s) has no pin (base64 of its Ed25519 identity key): read it on the relay: nfltr-relay identity", r.ID, r.URL)
		}
		open = open || r.Weight > 0
	}
	if !open {
		return errors.New("the relay list has no relay with a weight above 0: no share could start")
	}
	if l.MinAppWire < 0 || l.MinAppWire > 255 {
		return fmt.Errorf("min_app_wire %d is not 0..255", l.MinAppWire)
	}
	return nil
}

// SignDelegation is the root's signed delegation part (the input of
// SignList).
func SignDelegation(root ed25519.PrivateKey, d Delegation) ([]byte, error) {
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	if _, err := ParseDelegation(b); err != nil {
		return nil, err
	}
	return json.Marshal(part{Body: b, Sig: ed25519.Sign(root, signed(DelegationDomain, b))})
}

// SignList validates list and returns the published file: delegation
// (SignDelegation's part, unverified here: Verify is the client's check)
// and list signed by fleet, which must be the delegated key, with the
// delegation's epoch.
func SignList(fleet ed25519.PrivateKey, delegation, list []byte) ([]byte, error) {
	var dp part
	if err := json.Unmarshal(delegation, &dp); err != nil {
		return nil, fmt.Errorf("the delegation is not a signed delegation part: %w", err)
	}
	d, err := ParseDelegation(dp.Body)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(d.FleetKey, fleet.Public().(ed25519.PublicKey)) {
		return nil, errors.New("the fleet key is not the one the delegation names: sign with the delegated key, or have the root sign a delegation for this key")
	}
	l, err := Parse(list)
	if err != nil {
		return nil, err
	}
	if l.Epoch != d.Epoch {
		return nil, fmt.Errorf("the list's epoch %d is not the delegation's %d", l.Epoch, d.Epoch)
	}
	return json.Marshal(file{Delegation: dp, List: part{Body: list, Sig: ed25519.Sign(fleet, signed(Domain, list))}})
}

// Verify returns the list in f and its delegation when one of roots
// signed the delegation and the delegated fleet key signed the list for
// the delegation's epoch. Time and what was seen before are Accept's.
func Verify(f []byte, roots []ed25519.PublicKey) (List, Delegation, error) {
	var s file
	if err := json.Unmarshal(f, &s); err != nil {
		return List{}, Delegation{}, ErrSignature
	}
	d, err := delegated(s.Delegation, roots)
	if err != nil {
		return List{}, Delegation{}, err
	}
	if !ed25519.Verify(d.FleetKey, signed(Domain, s.List.Body), s.List.Sig) {
		return List{}, Delegation{}, ErrSignature
	}
	l, err := Parse(s.List.Body)
	if err != nil {
		return List{}, Delegation{}, err
	}
	if d.Epoch != l.Epoch {
		return List{}, Delegation{}, ErrSignature
	}
	return l, d, nil
}

// delegated is the delegation in p when one of roots signed it (the
// relay list's and the plans file's).
func delegated(p part, roots []ed25519.PublicKey) (Delegation, error) {
	for _, k := range roots {
		if len(k) != ed25519.PublicKeySize || !ed25519.Verify(k, signed(DelegationDomain, p.Body), p.Sig) {
			continue
		}
		return ParseDelegation(p.Body)
	}
	return Delegation{}, ErrSignature
}

// ErrExpired is a fetched list (or its delegation) past its expiry: the
// list held stays.
var ErrExpired = errors.New("the fetched relay list is expired; the list held stays in use")

// ErrRollback is a fetched list not newer than the one held: an older
// epoch, or an older or the same seq (a replay).
var ErrRollback = errors.New("the fetched relay list is not newer than the one held; the list held stays in use")

// Newer is whether l comes after held: a higher epoch, or the same epoch
// and a higher seq.
func (l List) Newer(held List) bool {
	return l.Epoch > held.Epoch || (l.Epoch == held.Epoch && l.Seq > held.Seq)
}

// Accept is the list a client takes from fetched file f at now, given the
// verified list it holds (nil: none): f verified under roots
// (Verify), its delegation and list unexpired, the list Newer than held.
// Any error: the held list stays in use, expired or not (a client never
// stops using a list for its age; only a newer one replaces it).
func Accept(f []byte, roots []ed25519.PublicKey, held *List, now time.Time) (List, error) {
	l, d, err := Verify(f, roots)
	if err != nil {
		return List{}, err
	}
	if !now.Before(d.Expires) || l.Expired(now) {
		return List{}, ErrExpired
	}
	if held != nil && !l.Newer(*held) {
		return List{}, ErrRollback
	}
	return l, nil
}

// Expired is whether l is past its expiry at now (a fetched list past it
// is not taken; one held stays in use).
func (l List) Expired(now time.Time) bool { return !now.Before(l.Expires) }

// Lookup resolves a code's relay id, whatever its weight.
func (l List) Lookup(id int) (Relay, bool) {
	for _, r := range l.Relays {
		if r.ID == id {
			return r, true
		}
	}
	return Relay{}, false
}

// Number is the share code number of channel at relay: the channel's
// decimal digits, then the relay id in CodeRelayDigits digits (225 at
// relay 3 with 2: 22503). Relay is a listed relay's id.
func (l List) Number(relay, channel int) (string, error) {
	if _, ok := l.Lookup(relay); !ok || channel < 1 || channel > MaxChannel {
		return "", fmt.Errorf("channel %d at relay %d makes no share code under this relay list (channel 1..%d at a listed relay)", channel, relay, MaxChannel)
	}
	return fmt.Sprintf("%d%0*d", channel, l.CodeRelayDigits, relay), nil
}

// Split reads a code number with a relay suffix of digits digits:
// canonical decimal (no leading zero), the relay 1..MaxID, the channel
// before it 1..MaxChannel.
func Split(number string, digits int) (relay, channel int, ok bool) {
	if digits < 1 || digits > MaxCodeRelayDigits || len(number) <= digits || number[0] == '0' {
		return 0, 0, false
	}
	for _, c := range number {
		if c < '0' || c > '9' {
			return 0, 0, false
		}
	}
	cut := len(number) - digits
	channel, err := strconv.Atoi(number[:cut])
	if err != nil || channel > MaxChannel {
		return 0, 0, false
	}
	relay, _ = strconv.Atoi(number[cut:]) // digits only, at most six
	return relay, channel, relay >= 1
}

// Nines is the reserved relay id at a code's digits digits, all nines (99
// for 2): "the relay this client is configured with", a relay on no list
// (a lab, a local test, a self-hosted relay). No listed relay has it at
// CodeRelayDigits (Validate), Resolve never returns it, and a client with
// no relay configured refuses such a code, naming the setting.
func Nines(digits int) int {
	n := 1
	for range digits {
		n *= 10
	}
	return n - 1
}

// Hop is where a code number may be: a listed relay and its channel.
type Hop struct {
	Relay   Relay
	Channel int
	Digits  int // the relay digits this split took: a claim names them (anonshare.At)
}

// Resolve is where number may be, in the order a receiver tries them:
// split by CodeRelayDigits, then (during a change of length) by
// PrevCodeRelayDigits; a split whose relay the list does not name, or
// that names the configured relay (Nines), is left out. None: the code
// names no relay of this list.
func (l List) Resolve(number string) []Hop {
	var out []Hop
	for _, d := range []int{l.CodeRelayDigits, l.PrevCodeRelayDigits} {
		id, ch, ok := Split(number, d)
		if !ok || id == Nines(d) {
			continue
		}
		if r, ok := l.Lookup(id); ok {
			out = append(out, Hop{r, ch, d})
		}
	}
	return out
}

// Pick draws a relay for a new share: weighted-random among region's
// relays with a weight above 0 (rnd(n) in [0,n); nil: crypto/rand); a
// region with none falls to the other regions in list order. False: the
// list has no relay to pick.
func (l List) Pick(region string, rnd func(n int) int) (Relay, bool) {
	if rnd == nil {
		rnd = func(n int) int {
			v, _ := rand.Int(rand.Reader, big.NewInt(int64(n))) // never fails for n > 0
			return int(v.Int64())
		}
	}
	for _, reg := range append([]string{region}, l.regions()...) {
		sum := 0
		for _, r := range l.Relays {
			if r.Region == reg {
				sum += r.Weight
			}
		}
		if sum == 0 {
			continue
		}
		n := rnd(sum)
		for _, r := range l.Relays {
			if r.Region == reg && r.Weight > 0 {
				if n < r.Weight {
					return r, true
				}
				n -= r.Weight
			}
		}
	}
	return Relay{}, false
}

// regions are the regions with a relay to pick, in list order, each with
// its first such relay.
func (l List) regions() []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range l.Relays {
		if r.Weight > 0 && !seen[r.Region] {
			seen[r.Region] = true
			out = append(out, r.Region)
		}
	}
	return out
}

// ProbeTimeout bounds Nearest.
var ProbeTimeout = 3 * time.Second

// Dial is a TCP connect for Nearest (nil: net.Dialer).
type Dial func(ctx context.Context, addr string) error

// Nearest is the region whose first pickable relay answers a TCP connect
// first (Happy Eyeballs, RFC 8305); one region is not probed; none
// answering is the first region.
func Nearest(ctx context.Context, l List, dial Dial) string {
	regs := l.regions()
	if len(regs) == 0 {
		return ""
	}
	if len(regs) == 1 {
		return regs[0]
	}
	if dial == nil {
		dial = func(ctx context.Context, addr string) error {
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			if err == nil {
				_ = c.Close()
			}
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	won := make(chan string, len(regs))
	for _, reg := range regs {
		r, _ := l.Pick(reg, func(int) int { return 0 })
		addr := r.Host()
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(addr, "443")
		}
		go func() {
			if dial(ctx, addr) == nil {
				won <- reg
				return
			}
			won <- ""
		}()
	}
	best, left := "", len(regs)
	for ; left > 0 && best == ""; left-- {
		best = <-won
	}
	cancel()
	for ; left > 0; left-- { // the losers end with ctx
		<-won
	}
	if best == "" {
		return regs[0]
	}
	return best
}

// Builtin is the bootstrap list shipped in the binaries (no signature;
// never expires; each relay pinned as in the signed list): relay n is
// https://ferry-r<n>.nfltr.xyz. A code of a listed relay resolves through
// it with no list fetched (nfltr-send receive <code>).
var Builtin = List{Seq: 1, Epoch: 1, CodeRelayDigits: 2, Relays: []Relay{
	{ID: 1, URL: "https://ferry-r1.nfltr.xyz", Region: "de", Weight: 100, Pin: FerryR1Pin},
}}

// FerryR1Pin is ferry-r1's key pin (Relay.Pin).
const FerryR1Pin = "z6q80ZD9lVrxb0mtu91gmnUxSMCV9dp/Us3lb1mLJyo="
