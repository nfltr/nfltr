// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaylist

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

var now = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

func key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func listJSON(t *testing.T, l List) []byte {
	t.Helper()
	b, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// testPin is a pin of the right form (no relay's key).
var testPin = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

func sample() List {
	return List{Seq: 100, Epoch: 1, Expires: now.Add(24 * time.Hour), CodeRelayDigits: 2, Relays: []Relay{
		{ID: 1, URL: "https://ferry-r1.nfltr.xyz", Region: "de", Weight: 100, Pin: testPin},
		{ID: 2, URL: "https://ferry-r2.nfltr.xyz", Region: "de", Weight: 0, Pin: testPin},
		{ID: 7, URL: "https://ferry-r7.nfltr.xyz:8443", Region: "sg", Weight: 10, Pin: testPin},
	}}
}

// signer is a test root and the fleet key it delegated epoch to.
type signer struct {
	root     ed25519.PublicKey
	rootPriv ed25519.PrivateKey
	fleet    ed25519.PrivateKey
	del      []byte
	epoch    int64
}

func newSigner(t *testing.T, epoch int64) *signer {
	t.Helper()
	root, rootPriv := key(t)
	s := &signer{root: root, rootPriv: rootPriv}
	s.rotate(t, epoch)
	return s
}

// rotate has the root delegate epoch to a new fleet key.
func (s *signer) rotate(t *testing.T, epoch int64) {
	t.Helper()
	pub, priv := key(t)
	d, err := SignDelegation(s.rootPriv, Delegation{FleetKey: pub, Epoch: epoch, Expires: now.Add(395 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	s.fleet, s.del, s.epoch = priv, d, epoch
}

func (s *signer) roots() []ed25519.PublicKey { return []ed25519.PublicKey{s.root} }

func (s *signer) sign(t *testing.T, list []byte) []byte {
	t.Helper()
	f, err := SignList(s.fleet, s.del, list)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// verify is Verify's list.
func verify(f []byte, roots []ed25519.PublicKey) (List, error) {
	l, _, err := Verify(f, roots)
	return l, err
}

// reparts is f with its parts changed by edit.
func reparts(t *testing.T, f []byte, edit func(p *file)) []byte {
	t.Helper()
	var p file
	if err := json.Unmarshal(f, &p); err != nil {
		t.Fatal(err)
	}
	edit(&p)
	b, _ := json.Marshal(p)
	return b
}

func TestSignVerify(t *testing.T) {
	t.Parallel()
	s := newSigner(t, 1)
	l, d, err := Verify(s.sign(t, listJSON(t, sample())), s.roots())
	if err != nil {
		t.Fatal(err)
	}
	if l.Seq != 100 || l.Epoch != 1 || len(l.Relays) != 3 || l.Relays[2].URL != "https://ferry-r7.nfltr.xyz:8443" || l.Relays[0].Pin != testPin {
		t.Fatalf("got %+v", l)
	}
	if d.Epoch != 1 || !bytes.Equal(d.FleetKey, s.fleet.Public().(ed25519.PublicKey)) {
		t.Fatalf("delegation %+v", d)
	}
}

// TestFormat is the published file's exact shape: the delegation part and
// the list part, each its body's bytes and signature (base64), the list's
// relays with pin.
func TestFormat(t *testing.T) {
	t.Parallel()
	s := newSigner(t, 1)
	var top map[string]map[string]json.RawMessage
	if err := json.Unmarshal(s.sign(t, listJSON(t, sample())), &top); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"delegation", "list"} {
		if len(top[k]) != 2 || top[k]["body"] == nil || top[k]["sig"] == nil {
			t.Fatalf("%s part: %v, want {body, sig}", k, top[k])
		}
	}
	if len(top) != 2 {
		t.Fatalf("top level %v, want delegation and list", top)
	}
	var del map[string]any
	var body []byte
	_ = json.Unmarshal(top["delegation"]["body"], &body)
	_ = json.Unmarshal(body, &del)
	if len(del) != 3 || del["fleet_key"] == nil || del["epoch"] == nil || del["expires"] == nil {
		t.Fatalf("delegation body %v, want fleet_key, epoch, expires", del)
	}
	b := listJSON(t, sample())
	for _, f := range []string{`"seq":100`, `"epoch":1`, `"expires":`, `"pin":"` + testPin + `"`} {
		if !bytes.Contains(b, []byte(f)) {
			t.Fatalf("list body %s lacks %s", b, f)
		}
	}
}

// TestTampered: a changed list or delegation byte, a flipped signature or
// garbage is refused.
func TestTampered(t *testing.T) {
	t.Parallel()
	s := newSigner(t, 1)
	f := s.sign(t, listJSON(t, sample()))
	l := sample()
	l.Relays[0].URL = "https://evil.example"
	for name, bad := range map[string][]byte{
		"list":           reparts(t, f, func(p *file) { p.List.Body = listJSON(t, l) }),
		"list sig":       reparts(t, f, func(p *file) { p.List.Sig[0] ^= 1 }),
		"delegation sig": reparts(t, f, func(p *file) { p.Delegation.Sig[0] ^= 1 }),
		"garbage":        []byte("{"),
	} {
		if _, err := verify(bad, s.roots()); !errors.Is(err, ErrSignature) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// TestWrongRoot (spec/RelayList.tla mutant wrong-root): a delegation no
// pinned root signed is refused, also one the fleet key signed itself.
func TestWrongRoot(t *testing.T) {
	t.Parallel()
	s := newSigner(t, 1)
	other, _ := key(t)
	f := s.sign(t, listJSON(t, sample()))
	if _, err := verify(f, []ed25519.PublicKey{other}); !errors.Is(err, ErrSignature) {
		t.Fatalf("other root: %v", err)
	}
	if _, err := verify(f, nil); !errors.Is(err, ErrSignature) {
		t.Fatalf("no root: %v", err)
	}
	self, err := SignDelegation(s.fleet, Delegation{FleetKey: s.fleet.Public().(ed25519.PublicKey), Epoch: 2, Expires: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	l := sample()
	l.Epoch = 2
	g, err := SignList(s.fleet, self, listJSON(t, l))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verify(g, s.roots()); !errors.Is(err, ErrSignature) {
		t.Fatalf("self-delegated fleet key: %v", err)
	}
}

// TestWrongFleet: a list a key other than the delegated one signed is
// refused (and SignList refuses to make it).
func TestWrongFleet(t *testing.T) {
	t.Parallel()
	s := newSigner(t, 1)
	_, other := key(t)
	if _, err := SignList(other, s.del, listJSON(t, sample())); err == nil || !strings.Contains(err.Error(), "not the one the delegation names") {
		t.Fatalf("SignList with another key: %v", err)
	}
	f := reparts(t, s.sign(t, listJSON(t, sample())), func(p *file) {
		p.List.Sig = ed25519.Sign(other, signed(Domain, p.List.Body))
	})
	if _, err := verify(f, s.roots()); !errors.Is(err, ErrSignature) {
		t.Fatalf("list by another key: %v", err)
	}
}

// TestEpochBound (mutant epoch-unbound): a list must carry its
// delegation's epoch; one claiming another epoch under a valid delegation
// is refused (an old fleet key cannot pass its list off as a newer
// epoch's).
func TestEpochBound(t *testing.T) {
	t.Parallel()
	s := newSigner(t, 1)
	l := sample()
	l.Epoch = 2
	if _, err := SignList(s.fleet, s.del, listJSON(t, l)); err == nil {
		t.Fatal("SignList took a list of another epoch")
	}
	f := reparts(t, s.sign(t, listJSON(t, sample())), func(p *file) {
		p.List.Body = listJSON(t, l)
		p.List.Sig = ed25519.Sign(s.fleet, signed(Domain, p.List.Body))
	})
	if _, err := verify(f, s.roots()); !errors.Is(err, ErrSignature) {
		t.Fatalf("list of epoch 2 under delegation 1: %v", err)
	}
}

// TestRootSet: any root in the pinned set verifies (the next root ships
// before it signs).
func TestRootSet(t *testing.T) {
	t.Parallel()
	s := newSigner(t, 1)
	old, _ := key(t)
	if _, err := verify(s.sign(t, listJSON(t, sample())), []ed25519.PublicKey{old, s.root}); err != nil {
		t.Fatal(err)
	}
}

// TestDomainSeparation binds each signed message to its role: a list
// signature over the bare bytes, or a root signature over a list body (a
// delegation part passed off as the list), is refused.
func TestDomainSeparation(t *testing.T) {
	t.Parallel()
	s := newSigner(t, 1)
	f := s.sign(t, listJSON(t, sample()))
	bare := reparts(t, f, func(p *file) { p.List.Sig = ed25519.Sign(s.fleet, p.List.Body) })
	if _, err := verify(bare, s.roots()); !errors.Is(err, ErrSignature) {
		t.Fatalf("undomained signature accepted: %v", err)
	}
	cross := reparts(t, f, func(p *file) { p.List.Sig = ed25519.Sign(s.fleet, signed(DelegationDomain, p.List.Body)) })
	if _, err := verify(cross, s.roots()); !errors.Is(err, ErrSignature) {
		t.Fatalf("delegation-domain signature on a list accepted: %v", err)
	}
	if Domain != "nfltr-relay-list-v2\n" || DelegationDomain != "nfltr-relay-delegation-v2\n" {
		t.Fatal("domain changed: every pinned client would refuse every list")
	}
}

// TestAccept is the client's rule (spec/RelayList.tla Fetch): a newer
// verified unexpired list replaces the held one; an expired one (list or
// delegation), a lower or equal seq (replay) or a lower epoch never does;
// a higher epoch (rotation) does whatever its seq.
func TestAccept(t *testing.T) {
	t.Parallel()
	s := newSigner(t, 2)
	at := func(seq int64, exp time.Duration) []byte {
		l := sample()
		l.Seq, l.Epoch, l.Expires = seq, s.epoch, now.Add(exp)
		return s.sign(t, listJSON(t, l))
	}
	first, err := Accept(at(100, time.Hour), s.roots(), nil, now)
	if err != nil || first.Seq != 100 {
		t.Fatalf("first list: %+v %v", first, err)
	}
	if l, err := Accept(at(101, time.Hour), s.roots(), &first, now); err != nil || l.Seq != 101 {
		t.Fatalf("newer seq: %+v %v", l, err)
	}
	for name, c := range map[string]struct {
		f    []byte
		want error
	}{
		"replay":  {at(100, time.Hour), ErrRollback},
		"lower":   {at(99, time.Hour), ErrRollback},
		"expired": {at(101, 0), ErrExpired},
	} {
		if _, err := Accept(c.f, s.roots(), &first, now); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	// a held list past its own expiry is still the floor
	if _, err := Accept(at(100, time.Hour), s.roots(), &first, now.Add(48*time.Hour)); err == nil {
		t.Error("an expired held list let a replay of it in")
	}
	// rotation: epoch 3, seq restarting low, replaces; epoch 2's newest list is then refused
	old := s.fleet
	oldDel := s.del
	s.rotate(t, 3)
	l3 := sample()
	l3.Seq, l3.Epoch = 1, 3
	got3, err := Accept(s.sign(t, listJSON(t, l3)), s.roots(), &first, now)
	if err != nil || got3.Epoch != 3 {
		t.Fatalf("rotation: %+v %v", got3, err)
	}
	l2 := sample()
	l2.Seq, l2.Epoch = 999999, 2
	f2, err := SignList(old, oldDel, listJSON(t, l2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Accept(f2, s.roots(), &got3, now); !errors.Is(err, ErrRollback) {
		t.Fatalf("an older epoch's list after rotation: %v", err)
	}
	// an expired delegation: its fleet key's lists are no longer taken
	ed, err := SignDelegation(s.rootPriv, Delegation{FleetKey: s.fleet.Public().(ed25519.PublicKey), Epoch: 4, Expires: now})
	if err != nil {
		t.Fatal(err)
	}
	l4 := sample()
	l4.Epoch = 4
	f4, err := SignList(s.fleet, ed, listJSON(t, l4))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Accept(f4, s.roots(), &got3, now); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired delegation: %v", err)
	}
}

func TestParseRefuses(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*List){
		"no relays":             func(l *List) { l.Relays = nil },
		"all weight 0":          func(l *List) { l.Relays[0].Weight = 0; l.Relays[2].Weight = 0 },
		"duplicate id":          func(l *List) { l.Relays[1].ID = 1 },
		"id 0":                  func(l *List) { l.Relays[0].ID = 0 },
		"id too big":            func(l *List) { l.Relays[0].ID = 1000000 },
		"http":                  func(l *List) { l.Relays[0].URL = "http://ferry-r1.nfltr.xyz" },
		"path":                  func(l *List) { l.Relays[0].URL = "https://ferry-r1.nfltr.xyz/x" },
		"userinfo":              func(l *List) { l.Relays[0].URL = "https://:@ferry-r1.nfltr.xyz" },
		"query":                 func(l *List) { l.Relays[0].URL = "https://ferry-r1.nfltr.xyz?a" },
		"no host":               func(l *List) { l.Relays[0].URL = "https://" },
		"no region":             func(l *List) { l.Relays[0].Region = "" },
		"negative weight":       func(l *List) { l.Relays[0].Weight = -1 },
		"weight too big":        func(l *List) { l.Relays[0].Weight = 1001 },
		"no seq":                func(l *List) { l.Seq = 0 },
		"no epoch":              func(l *List) { l.Epoch = 0 },
		"no expiry":             func(l *List) { l.Expires = time.Time{} },
		"no code digits":        func(l *List) { l.CodeRelayDigits = 0 },
		"code digits 7":         func(l *List) { l.CodeRelayDigits = 7 },
		"id over digits":        func(l *List) { l.Relays[0].ID = 100 },
		"prev = digits":         func(l *List) { l.PrevCodeRelayDigits = 2 },
		"prev 7":                func(l *List) { l.PrevCodeRelayDigits = 7 },
		"prev negative":         func(l *List) { l.PrevCodeRelayDigits = -1 },
		"negative stun":         func(l *List) { l.Relays[0].STUN = -1 },
		"stun too big":          func(l *List) { l.Relays[0].STUN = 65536 },
		"stun not the url port": func(l *List) { l.Relays[0].STUN = 3478 },
		"negative chain":        func(l *List) { l.Relays[0].Chain = -1 },
		"chain too big":         func(l *List) { l.Relays[0].Chain = 65536 },
		"min wire < 0":          func(l *List) { l.MinAppWire = -1 },
		"min wire > 255":        func(l *List) { l.MinAppWire = 256 },
		"no pin":                func(l *List) { l.Relays[1].Pin = "" },
		"short pin":             func(l *List) { l.Relays[1].Pin = "BwcH" },
		"pin not base64":        func(l *List) { l.Relays[1].Pin = strings.Repeat("!", 44) },
	}
	s := newSigner(t, 1)
	for name, f := range cases {
		l := sample()
		f(&l)
		if _, err := Parse(listJSON(t, l)); err == nil {
			t.Errorf("%s: parsed", name)
		}
		if _, err := SignList(s.fleet, s.del, listJSON(t, l)); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	l := sample()
	l.Relays[1].Pin = ""
	if _, err := Parse(listJSON(t, l)); err == nil || !strings.Contains(err.Error(), "nfltr-relay identity") {
		t.Errorf("no pin: %v, want the command that gets it", err)
	}
	for name, d := range map[string]Delegation{
		"no key":    {Epoch: 1, Expires: now},
		"no epoch":  {FleetKey: s.fleet.Public().(ed25519.PublicKey), Expires: now},
		"no expiry": {FleetKey: s.fleet.Public().(ed25519.PublicKey), Epoch: 1},
	} {
		if _, err := SignDelegation(s.rootPriv, d); err == nil {
			t.Errorf("delegation %s: signed", name)
		}
	}
}

// TestUnknownFieldsIgnored (forward compatibility, mutant
// relaylist-disallow-unknown): a list signed with fields this version does
// not know, at the top level and in a relay (a later tier or region
// metadata), and a delegation with one, verify and pick as the same list
// without them; a changed byte of one still fails the signature.
func TestUnknownFieldsIgnored(t *testing.T) {
	t.Parallel()
	s := newSigner(t, 1)
	db, _ := json.Marshal(map[string]any{"fleet_key": s.fleet.Public(), "epoch": 1, "expires": now.Add(time.Hour), "scope": "ferry"})
	s.del, _ = json.Marshal(part{Body: db, Sig: ed25519.Sign(s.rootPriv, signed(DelegationDomain, db))})
	p := `"pin":"` + testPin + `"`
	b := []byte(`{"seq":100,"epoch":1,"expires":"2026-12-11T12:00:00Z","code_relay_digits":2,"later":{"a":[1,2]},"relays":[` +
		`{"id":1,"url":"https://ferry-r1.nfltr.xyz","region":"de","weight":100,"tier":"plus","note":"x",` + p + `},` +
		`{"id":2,"url":"https://ferry-r2.nfltr.xyz","region":"de","weight":0,` + p + `},` +
		`{"id":7,"url":"https://ferry-r7.nfltr.xyz:8443","region":"sg","weight":10,"geo":{"lat":1.3},` + p + `}]}`)
	f, err := SignList(s.fleet, s.del, b)
	if err != nil {
		t.Fatalf("sign a list with unknown fields: %v", err)
	}
	l, err := verify(f, s.roots())
	if err != nil {
		t.Fatalf("verify a list with unknown fields: %v", err)
	}
	want := sample()
	if l.Seq != want.Seq || !l.Expires.Equal(want.Expires) || len(l.Relays) != len(want.Relays) {
		t.Fatalf("got %+v, want %+v", l, want)
	}
	for i := range want.Relays {
		if l.Relays[i] != want.Relays[i] {
			t.Fatalf("relay %d: %+v, want %+v", i, l.Relays[i], want.Relays[i])
		}
	}
	for _, region := range []string{"de", "sg", "us"} {
		for i := 0; i < 110; i++ {
			got, ok1 := l.Pick(region, func(int) int { return i })
			exp, ok2 := want.Pick(region, func(int) int { return i })
			if got != exp || ok1 != ok2 {
				t.Fatalf("pick %s/%d: %+v, want %+v", region, i, got, exp)
			}
		}
	}
	for name, bad := range map[string][]byte{
		"list":       reparts(t, f, func(p *file) { p.List.Body[bytes.Index(p.List.Body, []byte(`"x"`))+1] = 'y' }),
		"delegation": reparts(t, f, func(p *file) { p.Delegation.Body[bytes.Index(p.Delegation.Body, []byte(`"ferry"`))+1] = 'g' }),
	} {
		if _, err := verify(bad, s.roots()); !errors.Is(err, ErrSignature) {
			t.Fatalf("a changed byte in an unknown %s field verified: %v", name, err)
		}
	}
}

// TestSTUNAddr: a relay's "stun" names the STUN server on the relay's
// host at its URL's port (the share port's UDP, where the relay answers
// it beside its QUIC); none without the field; another port fails the
// list (one address, no drift). A client older than the field reads the
// same list without it (TestUnknownFieldsIgnored).
func TestSTUNAddr(t *testing.T) {
	t.Parallel()
	l, err := Parse([]byte(`{"seq":1,"epoch":1,"expires":"2026-12-11T12:00:00Z","code_relay_digits":2,"relays":[` +
		`{"id":1,"url":"https://ferry-r1.nfltr.xyz:8443","region":"de","weight":1,"stun":8443,"pin":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="},` +
		`{"id":2,"url":"https://[2001:db8::1]","region":"de","weight":1,"stun":443,"pin":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="},` +
		`{"id":3,"url":"https://ferry-r3.nfltr.xyz","region":"de","weight":1,"pin":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"ferry-r1.nfltr.xyz:8443", "[2001:db8::1]:443", ""} {
		if got := l.Relays[i].STUNAddr(); got != want {
			t.Errorf("relay %d: STUNAddr %q, want %q", l.Relays[i].ID, got, want)
		}
	}
	for _, url := range []string{"https://ferry-r1.nfltr.xyz:8443", "https://ferry-r1.nfltr.xyz"} {
		if _, err := Parse([]byte(`{"seq":1,"epoch":1,"expires":"2026-12-11T12:00:00Z","code_relay_digits":2,"relays":[` +
			`{"id":1,"url":"` + url + `","region":"de","weight":1,"stun":3478,"pin":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="}]}`)); err == nil {
			t.Errorf("%s with stun 3478 parsed; want refused (not the url's port)", url)
		}
	}
}

func TestExpired(t *testing.T) {
	t.Parallel()
	l := sample()
	if l.Expired(now) || !l.Expired(l.Expires) || !l.Expired(l.Expires.Add(time.Second)) {
		t.Fatal("expiry")
	}
}

func TestLookup(t *testing.T) {
	t.Parallel()
	l := sample()
	if r, ok := l.Lookup(2); !ok || r.Weight != 0 {
		t.Fatal("weight-0 relay must still resolve")
	}
	if _, ok := l.Lookup(3); ok {
		t.Fatal("unknown id resolved")
	}
}

func TestWeightZeroNeverPicked(t *testing.T) {
	t.Parallel()
	l := sample()
	seen := map[int]int{}
	for i := 0; i < 10000; i++ {
		r, ok := l.Pick("de", nil)
		if !ok {
			t.Fatal("no pick")
		}
		seen[r.ID]++
	}
	if seen[2] != 0 || seen[1] != 10000 {
		t.Fatalf("picks %v", seen)
	}
}

func TestPickWeighted(t *testing.T) {
	t.Parallel()
	l := List{Relays: []Relay{{ID: 1, Region: "de", Weight: 1}, {ID: 2, Region: "de", Weight: 3}, {ID: 3, Region: "sg", Weight: 5}}}
	seen := map[int]int{}
	for i := 0; i < 4; i++ { // a deterministic draw: 0 -> 1, 1..3 -> 2
		r, _ := l.Pick("de", func(int) int { return i })
		seen[r.ID]++
	}
	if seen[1] != 1 || seen[2] != 3 {
		t.Fatalf("picks %v", seen)
	}
}

// TestPickOtherRegion: a region with no relay to pick falls to the next
// region in list order; nothing to pick at all is false.
func TestPickOtherRegion(t *testing.T) {
	t.Parallel()
	l := sample()
	l.Relays[0].Weight = 0
	if r, ok := l.Pick("de", nil); !ok || r.ID != 7 {
		t.Fatalf("got %v %v", r, ok)
	}
	if r, ok := l.Pick("nowhere", nil); !ok || r.ID != 7 {
		t.Fatalf("unknown region: %v %v", r, ok)
	}
	if _, ok := (List{Relays: []Relay{{ID: 1, Weight: 0, Region: "de"}}}).Pick("de", nil); ok {
		t.Fatal("picked from nothing")
	}
}

func TestNearest(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := sample()
		dialed := 0
		one := List{Relays: l.Relays[:2]}
		if r := Nearest(context.Background(), one, func(context.Context, string) error { dialed++; return nil }); r != "de" || dialed != 0 {
			t.Fatalf("one region: %q, %d dials", r, dialed)
		}
		slow := func(ctx context.Context, addr string) error {
			if strings.HasPrefix(addr, "ferry-r1.") {
				ctx, cancel := context.WithTimeout(ctx, time.Second)
				defer cancel()
				<-ctx.Done()
				return nil
			}
			if addr != "ferry-r7.nfltr.xyz:8443" {
				t.Errorf("dialed %s", addr)
			}
			return nil
		}
		if r := Nearest(context.Background(), l, slow); r != "sg" {
			t.Fatalf("nearest %q", r)
		}
		down := func(context.Context, string) error { return errors.New("down") }
		if r := Nearest(context.Background(), l, down); r != "de" {
			t.Fatalf("all down: %q (want the first region)", r)
		}
	})
}

// TestCodeNumber: a code's number is the channel, then the relay id in
// code_relay_digits digits; the last code_relay_digits digits are the
// relay.
func TestCodeNumber(t *testing.T) {
	t.Parallel()
	l := sample()
	for _, c := range []struct {
		relay, ch int
		want      string
	}{{7, 225, "22507"}, {1, 1, "101"}, {2, 999999, "99999902"}} {
		n, err := l.Number(c.relay, c.ch)
		if err != nil || n != c.want {
			t.Errorf("Number(%d, %d) = %q %v, want %q", c.relay, c.ch, n, err, c.want)
		}
		h := l.Resolve(n)
		if len(h) != 1 || h[0].Relay.ID != c.relay || h[0].Channel != c.ch {
			t.Errorf("Resolve(%q) = %+v, want relay %d channel %d", n, h, c.relay, c.ch)
		}
	}
	for _, bad := range [][2]int{{3, 225}, {7, 0}, {7, 1000000}} {
		if n, err := l.Number(bad[0], bad[1]); err == nil {
			t.Errorf("Number(%d, %d) = %q, want a refusal", bad[0], bad[1], n)
		}
	}
	for _, bad := range []string{"", "7", "07", "02507", "225 07", "22500", "225x7", "100000007", "-22507"} {
		if h := l.Resolve(bad); len(h) != 0 {
			t.Errorf("Resolve(%q) = %+v, want none", bad, h)
		}
	}
}

// TestCodeDigitsChange: an app built when the list said 2 digits follows
// a list re-signed with 3 (no app update): it reads a 3-digit-suffix code,
// and during the switch (prev_code_relay_digits 2) still reads a code the
// sender drew under 2, current length first.
func TestCodeDigitsChange(t *testing.T) {
	t.Parallel()
	s := newSigner(t, 1)
	old := sample()
	old.Relays = append(old.Relays, Relay{ID: 3, URL: "https://ferry-r3.nfltr.xyz", Region: "de", Weight: 10, Pin: testPin})
	sent, err := old.Number(3, 225)
	if err != nil || sent != "22503" {
		t.Fatalf("Number under 2 digits = %q %v", sent, err)
	}
	next := old
	next.Seq, next.CodeRelayDigits, next.PrevCodeRelayDigits = 101, 3, 2
	next.Relays = append(next.Relays, Relay{ID: 503, URL: "https://ferry-503.nfltr.xyz", Region: "sg", Weight: 10, Pin: testPin})
	l, err := verify(s.sign(t, listJSON(t, next)), s.roots())
	if err != nil {
		t.Fatal(err)
	}
	now3, _ := l.Number(3, 225)
	if now3 != "225003" {
		t.Fatalf("Number under 3 digits = %q, want 225003", now3)
	}
	if h := l.Resolve(now3); len(h) == 0 || h[0].Relay.ID != 3 || h[0].Channel != 225 {
		t.Fatalf("Resolve(%q) = %+v, want relay 3 channel 225 first", now3, h)
	}
	h := l.Resolve(sent)
	if len(h) != 2 || h[0].Relay.ID != 503 || h[0].Channel != 22 || h[0].Digits != 3 || h[1].Relay.ID != 3 || h[1].Channel != 225 || h[1].Digits != 2 {
		t.Fatalf("Resolve(%q) during the switch = %+v, want relay 503 channel 22, then relay 3 channel 225", sent, h)
	}
	l.PrevCodeRelayDigits = 0 // the switch is over
	if h := l.Resolve(sent); len(h) != 1 || h[0].Relay.ID != 503 {
		t.Fatalf("Resolve(%q) after the switch = %+v, want relay 503 only", sent, h)
	}
}

// TestNinesReserved: the all-nines id at a code's length names the relay
// a client is configured with (a lab, a local test, a self-hosted relay):
// no signed list can give it to a relay, and Resolve never returns it, at
// the current length or the previous one.
func TestNinesReserved(t *testing.T) {
	t.Parallel()
	if Nines(1) != 9 || Nines(2) != 99 || Nines(3) != 999 {
		t.Fatalf("Nines(1..3) = %d %d %d, want 9 99 999", Nines(1), Nines(2), Nines(3))
	}
	s := newSigner(t, 1)
	l := sample()
	l.Relays[0].ID = 99
	_, err := Parse(listJSON(t, l))
	if err == nil || !strings.Contains(err.Error(), "reserved") || !strings.Contains(err.Error(), "give the relay another id") {
		t.Fatalf("a list naming relay 99 at 2 digits: %v, want refused as reserved with the next step", err)
	}
	if _, err := SignList(s.fleet, s.del, listJSON(t, l)); err == nil {
		t.Fatal("a list naming relay 99 at 2 digits was signed")
	}
	l.CodeRelayDigits, l.PrevCodeRelayDigits = 3, 2 // 99 is an ordinary id at 3 digits
	if _, err := Parse(listJSON(t, l)); err != nil {
		t.Fatalf("relay 99 at 3 digits: %v", err)
	}
	if h := l.Resolve("22599"); len(h) != 0 {
		t.Fatalf("Resolve(22599) during a 2 -> 3 change = %+v, want none (99 at 2 digits is the configured relay)", h)
	}
	if h := l.Resolve("225099"); len(h) != 1 || h[0].Relay.ID != 99 || h[0].Channel != 225 {
		t.Fatalf("Resolve(225099) = %+v, want relay 99 channel 225", h)
	}
}

// TestMinAppWireSigned: min_app_wire rides the signed list;
// absent is 0 (no minimum); a changed number fails the signature.
func TestMinAppWireSigned(t *testing.T) {
	t.Parallel()
	s := newSigner(t, 1)
	l := sample()
	l.MinAppWire = 4
	f := s.sign(t, listJSON(t, l))
	got, err := verify(f, s.roots())
	if err != nil || got.MinAppWire != 4 {
		t.Fatalf("min_app_wire %d %v, want 4", got.MinAppWire, err)
	}
	if !bytes.Contains(listJSON(t, l), []byte(`"min_app_wire":4`)) || bytes.Contains(listJSON(t, sample()), []byte("min_app_wire")) {
		t.Fatal("min_app_wire is not the field's name, or an absent one is written")
	}
	bad := reparts(t, f, func(p *file) {
		p.List.Body = bytes.Replace(p.List.Body, []byte(`"min_app_wire":4`), []byte(`"min_app_wire":3`), 1)
	})
	if _, err := verify(bad, s.roots()); err == nil {
		t.Fatal("a lowered min_app_wire verified")
	}
}

// TestOff: a list names the features it turns off; a name this version does
// not know is nothing to it, and a list with none is signed as before.
func TestOff(t *testing.T) {
	t.Parallel()
	s := newSigner(t, 1)
	l := sample()
	b, err := json.Marshal(l)
	if err != nil || bytes.Contains(b, []byte(`"off"`)) {
		t.Fatalf("a list that turns nothing off: %s, %v", b, err)
	}
	l.Off = []string{FeatureCopyBehind, "a-later-one"}
	b, _ = json.Marshal(l)
	f, err := SignList(s.fleet, s.del, b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := verify(f, s.roots())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range Features() {
		if got.IsOff(name) != (name == FeatureCopyBehind) {
			t.Errorf("%s off: %v", name, got.IsOff(name))
		}
		if Builtin.IsOff(name) {
			t.Errorf("the built-in list turns %s off", name)
		}
	}
}
