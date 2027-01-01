// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaylist

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"
)

// fuzzSigner is a fixed root and fleet key (seeded, so every run's seeds
// are the same bytes) with the root's delegation of epoch 1.
type fuzzSigner struct {
	root, fleet ed25519.PrivateKey
	del         []byte
}

func newFuzzSigner(f *testing.F) *fuzzSigner {
	f.Helper()
	s := &fuzzSigner{
		root:  ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize)),
		fleet: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize)),
	}
	d, err := SignDelegation(s.root, Delegation{FleetKey: s.fleet.Public().(ed25519.PublicKey), Epoch: 1, Expires: now.Add(395 * 24 * time.Hour)})
	if err != nil {
		f.Fatal(err)
	}
	s.del = d
	return s
}

func (s *fuzzSigner) roots() []ed25519.PublicKey {
	return []ed25519.PublicKey{s.root.Public().(ed25519.PublicKey)}
}

// fuzzLists are valid list bodies (json.Marshal of the package's List, as
// the signer publishes them).
func fuzzLists(f *testing.F) [][]byte {
	f.Helper()
	full := sample()
	full.PrevCodeRelayDigits = 1
	full.MinAppWire = 3
	full.Relays[0].STUN, full.Relays[0].Chain = 443, 4433
	var out [][]byte
	for _, l := range []List{sample(), full} {
		b, err := json.Marshal(l)
		if err != nil {
			f.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

// fuzzPlans are valid plans bodies.
func fuzzPlans(f *testing.F) [][]byte {
	f.Helper()
	var out [][]byte
	for _, p := range []Plans{
		{Version: 1, Epoch: 1, Expires: now.Add(7 * 24 * time.Hour), Tiers: []Tier{{Tier: "free", Cap: 5e9, Allowance: 10e9}, {Tier: "oneoff", Cap: 250e9, Allowance: 250e9, Days: 7}}},
		{Version: 9, Epoch: 1, Expires: now.Add(time.Hour), Tiers: []Tier{{Tier: "x"}}},
	} {
		b, err := json.Marshal(p)
		if err != nil {
			f.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

// canon is v's JSON, the form compared for equality (time.Time's location
// pointer differs across parses, its RFC 3339 text does not).
func canon(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("re-marshal of an accepted value: %v", err)
	}
	return b
}

// FuzzParse feeds arbitrary list bodies (the fetched file's list part,
// from the network) to Parse: no panic; an accepted list validates, and
// its re-marshal parses back to the same list (canonical).
func FuzzParse(f *testing.F) {
	for _, b := range fuzzLists(f) {
		f.Add(b)
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"seq":1,"epoch":1,"expires":"2027-01-01T00:00:00+05:30","code_relay_digits":1,"relays":[{"id":1,"url":"https://a","region":"x","weight":1,"pin":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="}]} trailing`))
	f.Add([]byte(`{"seq":1,"relays":[{"id":9,"url":"https://a/?"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := Parse(b)
		if err != nil {
			return
		}
		if err := l.Validate(); err != nil {
			t.Fatalf("accepted list does not validate: %v", err)
		}
		c := canon(t, l)
		l2, err := Parse(c)
		if err != nil {
			t.Fatalf("re-marshal %s of an accepted list refused: %v", c, err)
		}
		if c2 := canon(t, l2); !bytes.Equal(c, c2) {
			t.Fatalf("not canonical:\n%s\n%s", c, c2)
		}
	})
}

// FuzzParseDelegation feeds arbitrary delegation bodies (the fetched
// file's delegation part) to ParseDelegation: no panic; a refusal is the
// zero Delegation; an accepted one has a 32-byte key, an epoch and an
// expiry, and round-trips through json.Marshal.
func FuzzParseDelegation(f *testing.F) {
	s := newFuzzSigner(f)
	var dp part
	if err := json.Unmarshal(s.del, &dp); err != nil {
		f.Fatal(err)
	}
	f.Add(dp.Body)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"fleet_key":"AAAA","epoch":1,"expires":"2027-01-01T00:00:00Z"}`))
	f.Add([]byte(`{"fleet_key":null,"epoch":-1}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := ParseDelegation(b)
		if err != nil {
			if d.FleetKey != nil || d.Epoch != 0 || !d.Expires.IsZero() {
				t.Fatalf("refusal %v returned %+v", err, d)
			}
			return
		}
		if len(d.FleetKey) != ed25519.PublicKeySize || d.Epoch <= 0 || d.Expires.IsZero() {
			t.Fatalf("accepted an invalid delegation %+v", d)
		}
		c := canon(t, d)
		d2, err := ParseDelegation(c)
		if err != nil {
			t.Fatalf("re-marshal %s refused: %v", c, err)
		}
		if c2 := canon(t, d2); !bytes.Equal(c, c2) {
			t.Fatalf("not canonical:\n%s\n%s", c, c2)
		}
	})
}

// FuzzVerifyAccept feeds arbitrary fetched relay list files to Verify and
// Accept under a fixed root: no panic; a refusal is the zero List (and
// Delegation); a verified file's list is Parse of its list body with the
// delegation's epoch; an accepted list is Verify's, unexpired at now and
// Newer than the one held.
func FuzzVerifyAccept(f *testing.F) {
	s := newFuzzSigner(f)
	for _, b := range fuzzLists(f) {
		sf, err := SignList(s.fleet, s.del, b)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(sf)
		f.Add(sf[:len(sf)/2])
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"delegation":{"body":"","sig":""},"list":{"body":"","sig":""}}`))
	f.Add([]byte(`[]`))
	held := sample()
	held.Seq = 50
	roots := s.roots()
	f.Fuzz(func(t *testing.T, b []byte) {
		l, d, err := Verify(b, roots)
		if err != nil {
			if !bytes.Equal(canon(t, l), canon(t, List{})) || !bytes.Equal(canon(t, d), canon(t, Delegation{})) {
				t.Fatalf("refusal %v returned %+v %+v", err, l, d)
			}
		} else {
			var sf file
			if json.Unmarshal(b, &sf) != nil {
				t.Fatal("verified a file that does not unmarshal")
			}
			pl, perr := Parse(sf.List.Body)
			if perr != nil || !bytes.Equal(canon(t, pl), canon(t, l)) {
				t.Fatalf("verified list %+v is not Parse of its body (%v)", l, perr)
			}
			if l.Epoch != d.Epoch {
				t.Fatalf("verified list epoch %d, delegation %d", l.Epoch, d.Epoch)
			}
		}
		a, aerr := Accept(b, roots, &held, now)
		if aerr != nil {
			if !bytes.Equal(canon(t, a), canon(t, List{})) {
				t.Fatalf("refusal %v returned %+v", aerr, a)
			}
			return
		}
		if err != nil {
			t.Fatalf("accepted a file Verify refused: %v", err)
		}
		if !bytes.Equal(canon(t, a), canon(t, l)) || a.Expired(now) || !now.Before(d.Expires) || !a.Newer(held) {
			t.Fatalf("accepted %+v (delegation %+v), held %+v", a, d, held)
		}
	})
}

// FuzzSignListVerify feeds arbitrary list bodies to SignList and the
// result to Verify: whatever the signer signs, the client verifies to
// Parse of the same body (the signer never publishes a list the client
// refuses), and every body Parse takes with the delegation's epoch is
// signed.
func FuzzSignListVerify(f *testing.F) {
	s := newFuzzSigner(f)
	for _, b := range fuzzLists(f) {
		f.Add(b)
	}
	f.Add([]byte(`{"seq":1,"epoch":2}`))
	roots := s.roots()
	f.Fuzz(func(t *testing.T, b []byte) {
		pl, perr := Parse(b)
		sf, err := SignList(s.fleet, s.del, b)
		if err != nil {
			if perr == nil && pl.Epoch == 1 {
				t.Fatalf("SignList refused a valid epoch-1 list: %v", err)
			}
			return
		}
		l, _, err := Verify(sf, roots)
		if err != nil {
			t.Fatalf("Verify refused SignList's file: %v", err)
		}
		if perr != nil || !bytes.Equal(canon(t, l), canon(t, pl)) {
			t.Fatalf("verified %+v, Parse %+v (%v)", l, pl, perr)
		}
	})
}

// FuzzParsePlans feeds arbitrary plans bodies (the fetched plans file's
// plans part) to ParsePlans: no panic; a refusal is the zero Plans; an
// accepted one has a version, epoch, expiry and tiers, and its re-marshal
// parses back to the same plans.
func FuzzParsePlans(f *testing.F) {
	for _, b := range fuzzPlans(f) {
		f.Add(b)
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"version":1,"epoch":1,"expires":"2027-01-01T00:00:00Z","tiers":[]}`))
	f.Add([]byte(`{"version":1,"epoch":1,"expires":"2027-01-01T00:00:00Z","tiers":[null]}x`))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParsePlans(b)
		if err != nil {
			if !bytes.Equal(canon(t, p), canon(t, Plans{})) {
				t.Fatalf("refusal %v returned %+v", err, p)
			}
			return
		}
		if p.Version <= 0 || p.Epoch <= 0 || p.Expires.IsZero() || len(p.Tiers) == 0 {
			t.Fatalf("accepted invalid plans %+v", p)
		}
		c := canon(t, p)
		p2, err := ParsePlans(c)
		if err != nil {
			t.Fatalf("re-marshal %s refused: %v", c, err)
		}
		if c2 := canon(t, p2); !bytes.Equal(c, c2) {
			t.Fatalf("not canonical:\n%s\n%s", c, c2)
		}
	})
}

// FuzzVerifyAcceptPlans feeds arbitrary fetched plans files to
// VerifyPlans and AcceptPlans under a fixed root: no panic; a refusal is
// the zero Plans; verified plans are ParsePlans of their body with the
// delegation's epoch; accepted plans are VerifyPlans', unexpired at now
// and newer than the ones held.
func FuzzVerifyAcceptPlans(f *testing.F) {
	s := newFuzzSigner(f)
	for _, b := range fuzzPlans(f) {
		sf, err := SignPlans(s.fleet, s.del, b)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(sf)
		f.Add(sf[:len(sf)/2])
	}
	// a list file is no plans file (domain separation)
	if lf, err := SignList(s.fleet, s.del, fuzzLists(f)[0]); err == nil {
		f.Add(bytes.Replace(lf, []byte(`"list"`), []byte(`"plans"`), 1))
	}
	f.Add([]byte(`{}`))
	held := Plans{Version: 5, Epoch: 1}
	roots := s.roots()
	f.Fuzz(func(t *testing.T, b []byte) {
		p, d, err := VerifyPlans(b, roots)
		if err != nil {
			if !bytes.Equal(canon(t, p), canon(t, Plans{})) || !bytes.Equal(canon(t, d), canon(t, Delegation{})) {
				t.Fatalf("refusal %v returned %+v %+v", err, p, d)
			}
		} else {
			var sf plansFile
			if json.Unmarshal(b, &sf) != nil {
				t.Fatal("verified a file that does not unmarshal")
			}
			pp, perr := ParsePlans(sf.Plans.Body)
			if perr != nil || !bytes.Equal(canon(t, pp), canon(t, p)) || p.Epoch != d.Epoch {
				t.Fatalf("verified plans %+v (delegation %+v) are not ParsePlans of their body (%v)", p, d, perr)
			}
		}
		a, aerr := AcceptPlans(b, roots, &held, now)
		if aerr != nil {
			if !bytes.Equal(canon(t, a), canon(t, Plans{})) {
				t.Fatalf("refusal %v returned %+v", aerr, a)
			}
			return
		}
		if err != nil {
			t.Fatalf("accepted a file VerifyPlans refused: %v", err)
		}
		newer := a.Epoch > held.Epoch || (a.Epoch == held.Epoch && a.Version > held.Version)
		if !bytes.Equal(canon(t, a), canon(t, p)) || a.Expired(now) || !now.Before(d.Expires) || !newer {
			t.Fatalf("accepted %+v (delegation %+v), held %+v", a, d, held)
		}
	})
}
