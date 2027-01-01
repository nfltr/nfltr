// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pair

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

// script is a synchronous Channel: Recv pops the queued records (io.EOF
// when none is left), Send records what the side under test wrote.
type script struct {
	in   []rec
	sent []rec
}

func (s *script) Send(_ context.Context, t RecType, body []byte) error {
	s.sent = append(s.sent, rec{t, bytes.Clone(body)})
	return nil
}

func (s *script) Recv(context.Context) (RecType, []byte, error) {
	if len(s.in) == 0 {
		return "", nil, io.EOF
	}
	r := s.in[0]
	s.in = s.in[1:]
	return r.t, r.body, nil
}

// fuzzParty is a fixed machine key, org root, sid and secret; Exp is far
// ahead on the real clock (Run's deadline), Now a fixed instant before it.
type fuzzParty struct {
	machine, root ed25519.PrivateKey
	sid           [16]byte
	secret        []byte
	fp            [32]byte
}

func newFuzzParty(f *testing.F) *fuzzParty {
	f.Helper()
	p := &fuzzParty{
		machine: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize)),
		root:    ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize)),
		secret:  bytes.Repeat([]byte{6}, 16),
	}
	copy(p.sid[:], bytes.Repeat([]byte{5}, 16))
	fp, err := Fingerprint(p.machine.Public())
	if err != nil {
		f.Fatal(err)
	}
	p.fp = fp
	return p
}

func (p *fuzzParty) computer() *Computer {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	return &Computer{Key: p.machine, Hostname: "mac-mini", OS: "macOS", SID: p.sid, Secret: p.secret,
		Exp: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), Now: func() time.Time { return now }}
}

func (p *fuzzParty) phone(withFP bool) *Phone {
	ph := &Phone{SID: p.sid, Secret: p.secret, Org: "acme", Root: p.root.Public()}
	if withFP {
		fp := p.fp
		ph.FP = &fp
	}
	return ph
}

// records are the honest bodies each side's own writers produce: OFFER
// and REVEAL from Computer.Run, COMMIT from Phone.Commit, BUNDLE from
// Phone.SendBundle.
func (p *fuzzParty) records(f *testing.F) (offer, commit, reveal, bundle []byte) {
	f.Helper()
	ctx := context.Background()
	ph := &script{}
	o, err := NewOffer(p.machine.Public(), "mac-mini", "macOS")
	if err != nil {
		f.Fatal(err)
	}
	_, _ = p.phone(true).Commit(ctx, ph, &Offered{Offer: o, Key: p.machine.Public().(ed25519.PublicKey)})
	commit = ph.sent[0].body
	rfp := sha256.Sum256(mustDER(f, p.root.Public()))
	if err := p.phone(true).SendBundle(ctx, ph, Bundle{Org: "acme", RootFP: rfp[:], RecoveryFP: bytes.Repeat([]byte{1}, 32),
		Relay: "relay.example", Person: "alice@example.com", LogPos: 42}); err != nil {
		f.Fatal(err)
	}
	bundle = ph.sent[1].body
	cs := &script{in: []rec{{RecCommit, commit}}}
	_, _ = p.computer().Run(ctx, cs)
	if len(cs.sent) != 2 {
		f.Fatalf("computer sent %d records", len(cs.sent))
	}
	return cs.sent[0].body, commit, cs.sent[1].body, bundle
}

func mustDER(f *testing.F, k any) []byte {
	f.Helper()
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		f.Fatal(err)
	}
	return der
}

// FuzzParseURL feeds arbitrary scanned QR strings (another party's QR) to
// ParseURL: no panic; a refusal is the zero QR; an accepted QR's URL is
// exactly the scanned string (the parse is the strict inverse of URL).
func FuzzParseURL(f *testing.F) {
	p := newFuzzParty(f)
	for _, host := range []string{"relay.example", "relay.example:8443", "[::1]:443"} {
		q, err := NewQR(host, p.machine.Public())
		if err != nil {
			f.Fatal(err)
		}
		u := q.URL()
		f.Add(u)
		f.Add(u + "=")
		f.Add(strings.Replace(u, "/p#", "/p?", 1))
	}
	f.Add("https:///p#..")
	f.Add("https://a/p#AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		q, err := ParseURL(s)
		if err != nil {
			if q != (QR{}) {
				t.Fatalf("refusal returned %+v", q)
			}
			return
		}
		if u := q.URL(); u != s {
			t.Fatalf("ParseURL(%q).URL() = %q", s, u)
		}
		if q2, err := ParseURL(q.URL()); err != nil || q2 != q {
			t.Fatalf("re-parse %+v, %v", q2, err)
		}
	})
}

// FuzzPhoneReadOffer feeds an arbitrary first record (type and body, from
// the computer over the pair mailbox) to Phone.ReadOffer, with and
// without the QR's fingerprint: no panic; a refusal returns nil; an
// accepted OFFER is of type OFFER, its key's SPKI hashes to the QR's
// fingerprint (when there is one), is the Ed25519 key returned, and its
// FPWords are that hash's.
func FuzzPhoneReadOffer(f *testing.F) {
	p := newFuzzParty(f)
	offer, commit, _, _ := p.records(f)
	f.Add(string(RecOffer), offer, true)
	f.Add(string(RecOffer), offer, false)
	f.Add(string(RecCommit), offer, true)
	f.Add(string(RecOffer), commit, false)
	f.Add(string(RecOffer), []byte(`{"key":"AAAA"}`), false)
	f.Add(string(RecOffer), []byte(`null`), false)
	f.Fuzz(func(t *testing.T, typ string, body []byte, withFP bool) {
		ph := p.phone(withFP)
		o, err := ph.ReadOffer(context.Background(), &script{in: []rec{{RecType(typ), body}}})
		if err != nil {
			if o != nil {
				t.Fatalf("refusal %v returned %+v", err, o)
			}
			return
		}
		if RecType(typ) != RecOffer {
			t.Fatalf("took a %q record as the OFFER", typ)
		}
		fp := sha256.Sum256(o.Offer.Key)
		if withFP && fp != p.fp {
			t.Fatal("took an offer whose key is not the QR's")
		}
		pub, err := x509.ParsePKIXPublicKey(o.Offer.Key)
		if k, ok := pub.(ed25519.PublicKey); err != nil || !ok || !k.Equal(o.Key) {
			t.Fatalf("offered key %x is not the returned Ed25519 key %x", o.Offer.Key, o.Key)
		}
		if o.FPWords != FPWords(fp) {
			t.Fatal("FPWords are not the offered key's")
		}
	})
}

// FuzzPhoneCommit feeds an arbitrary REVEAL record (type and body, from
// the computer) to Phone.Commit after an honest OFFER: no panic; it sends
// exactly the COMMIT of its own root first; it returns words only for a
// REVEAL record whose 16-byte nonce the offered key signed, and those are
// the words of (root, sid, secret, nonce).
func FuzzPhoneCommit(f *testing.F) {
	p := newFuzzParty(f)
	_, commit, reveal, bundle := p.records(f)
	f.Add(string(RecReveal), reveal)
	f.Add(string(RecBundle), reveal)
	f.Add(string(RecReveal), bundle)
	f.Add(string(RecReveal), []byte(`{"nonce":"AAAAAAAAAAAAAAAAAAAAAA==","sig":""}`))
	f.Add(string(RecReveal), []byte(`{}`))
	o, err := NewOffer(p.machine.Public(), "mac-mini", "macOS")
	if err != nil {
		f.Fatal(err)
	}
	off := &Offered{Offer: o, Key: p.machine.Public().(ed25519.PublicKey)}
	rootFP := sha256.Sum256(mustDER(f, p.root.Public()))
	f.Fuzz(func(t *testing.T, typ string, body []byte) {
		ch := &script{in: []rec{{RecType(typ), body}}}
		w, err := p.phone(true).Commit(context.Background(), ch, off)
		if len(ch.sent) != 1 || ch.sent[0].t != RecCommit || !bytes.Equal(ch.sent[0].body, commit) {
			t.Fatalf("sent %+v, want the one COMMIT", ch.sent)
		}
		if err != nil {
			if w != ([4]string{}) {
				t.Fatalf("refusal %v returned words %v", err, w)
			}
			return
		}
		var r Reveal
		if RecType(typ) != RecReveal || json.Unmarshal(body, &r) != nil || len(r.Nonce) != 16 {
			t.Fatalf("took a %q record %q as the REVEAL", typ, body)
		}
		sum := revealDigest(p.sid, r.Nonce)
		if !ed25519.Verify(off.Key, sum[:], r.Sig) {
			t.Fatal("took a reveal the offered key did not sign")
		}
		if w != Words(rootFP, p.sid, p.secret, [16]byte(r.Nonce)) {
			t.Fatalf("words %v are not those of the root, session and nonce", w)
		}
	})
}

// FuzzComputerRun feeds two arbitrary records (type and body each, from
// the phone) to Computer.Run as the COMMIT and the BUNDLE: no panic; it
// sends the OFFER, and a REVEAL only after a COMMIT record of an org and
// a parseable root; a refusal returns nil; an accepted Pending holds a
// BUNDLE record of the committed org and root, that root, and the words
// of (root, sid, secret, the revealed nonce), and the REVEAL it sent is
// signed by the machine key.
func FuzzComputerRun(f *testing.F) {
	p := newFuzzParty(f)
	offer, commit, reveal, bundle := p.records(f)
	f.Add(string(RecCommit), commit, string(RecBundle), bundle)
	f.Add(string(RecCommit), commit, string(RecCommit), commit)
	f.Add(string(RecReveal), reveal, string(RecBundle), bundle)
	f.Add(string(RecCommit), commit, string(RecBundle), offer)
	f.Add(string(RecCommit), []byte(`{"org":"acme","root":"AAAA"}`), string(RecBundle), bundle)
	f.Add(string(RecCommit), commit, string(RecBundle), []byte(`{"org":"acme","root_fp":null}`))
	f.Fuzz(func(t *testing.T, t1 string, b1 []byte, t2 string, b2 []byte) {
		ch := &script{in: []rec{{RecType(t1), b1}, {RecType(t2), b2}}}
		pend, err := p.computer().Run(context.Background(), ch)
		if len(ch.sent) == 0 || ch.sent[0].t != RecOffer || !bytes.Equal(ch.sent[0].body, offer) {
			t.Fatalf("first record sent %+v, want the OFFER", ch.sent)
		}
		var cm Commit
		var root any
		if len(ch.sent) > 1 {
			if len(ch.sent) != 2 || ch.sent[1].t != RecReveal {
				t.Fatalf("sent %+v", ch.sent)
			}
			var perr error
			if RecType(t1) != RecCommit || json.Unmarshal(b1, &cm) != nil || cm.Org == "" {
				t.Fatalf("revealed after a %q record %q", t1, b1)
			}
			if root, perr = x509.ParsePKIXPublicKey(cm.Root); perr != nil {
				t.Fatalf("revealed after a commit of no root: %v", perr)
			}
		}
		if err != nil {
			if pend != nil {
				t.Fatalf("refusal %v returned %+v", err, pend)
			}
			return
		}
		if len(ch.sent) != 2 {
			t.Fatal("joined without a REVEAL")
		}
		var r Reveal
		if json.Unmarshal(ch.sent[1].body, &r) != nil || len(r.Nonce) != 16 {
			t.Fatalf("REVEAL %q", ch.sent[1].body)
		}
		sum := revealDigest(p.sid, r.Nonce)
		if !ed25519.Verify(p.machine.Public().(ed25519.PublicKey), sum[:], r.Sig) {
			t.Fatal("REVEAL not signed by the machine key")
		}
		rootFP := sha256.Sum256(cm.Root)
		if RecType(t2) != RecBundle || pend.Bundle.Org != cm.Org || !bytes.Equal(pend.Bundle.RootFP, rootFP[:]) {
			t.Fatalf("took a %q record %+v for commit %+v", t2, pend.Bundle, cm)
		}
		if k, ok := root.(interface{ Equal(crypto.PublicKey) bool }); !ok || !k.Equal(pend.Root) {
			t.Fatalf("pending root %v is not the committed %v", pend.Root, root)
		}
		if pend.Words != Words(rootFP, p.sid, p.secret, [16]byte(r.Nonce)) {
			t.Fatal("words are not those of the root, session and nonce")
		}
	})
}
