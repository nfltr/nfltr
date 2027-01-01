// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pair

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// pipe is the port's fake: the two ends of one PAKE-confirmed record
// channel (the anon-share mailbox after CONFIRM).
type pipe struct {
	in  <-chan rec
	out chan<- rec
}

type rec struct {
	t    RecType
	body []byte
}

func pipes() (*pipe, *pipe) {
	a, b := make(chan rec, 8), make(chan rec, 8)
	return &pipe{in: a, out: b}, &pipe{in: b, out: a}
}

func (p *pipe) Send(ctx context.Context, t RecType, body []byte) error {
	select {
	case p.out <- rec{t, body}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *pipe) Recv(ctx context.Context) (RecType, []byte, error) {
	select {
	case r := <-p.in:
		return r.t, r.body, nil
	case <-ctx.Done():
		return "", nil, ctx.Err()
	}
}

func p256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// edKey is a machine key: Ed25519, as relay org/orgenrol makes it.
func edKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func seq(from, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(from + i)
	}
	return b
}

// The BIP-39 English list is the published one (bitcoin/bips
// bip-0039/english.txt, MIT): 2048 words, this SHA-256.
func TestWordlistIsBIP39English(t *testing.T) {
	t.Parallel()
	sum := sha256.Sum256([]byte(bip39English))
	if got := hex.EncodeToString(sum[:]); got != "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda" {
		t.Fatalf("bip39_english.txt sha256 %s", got)
	}
	if len(wordlist) != 2048 || wordlist[0] != "abandon" || wordlist[2047] != "zoo" {
		t.Fatalf("wordlist: %d words", len(wordlist))
	}
}

// Vectors (computed independently with Python hashlib, the design's
// formula): the first 44 bits as four 11-bit indices, big-endian.
func TestWordsVectors(t *testing.T) {
	t.Parallel()
	var fp, root [32]byte
	copy(fp[:], seq(0, 32))
	copy(root[:], seq(0, 32))
	var sid, nonce [16]byte
	copy(sid[:], seq(32, 16))
	copy(nonce[:], seq(64, 16))
	for _, c := range []struct {
		name string
		got  [4]string
		want string
	}{
		{"fingerprint", FPWords(fp), "abandon amount liar amount"},
		{"confirm qr", Words(root, sid, seq(48, 16), nonce), "name tiger return hobby"},
		{"confirm code", Words(root, sid, []byte("417-orbit-velvet-zoo"), nonce), "source hard define wrap"},
	} {
		if g := strings.Join(c.got[:], " "); g != c.want {
			t.Errorf("%s: %q, want %q", c.name, g, c.want)
		}
	}
}

// JoinConfirmed rests on the words binding the root and this session: a
// change of root, sid, secret or nonce changes them (pair_qr.pv
// bind(sn, s, n); mutant fp-words: the root's words alone).
func TestWordsBindRootAndSession(t *testing.T) {
	t.Parallel()
	var root [32]byte
	copy(root[:], seq(0, 32))
	var sid, nonce [16]byte
	copy(sid[:], seq(32, 16))
	copy(nonce[:], seq(64, 16))
	secret := seq(48, 16)
	base := Words(root, sid, secret, nonce)
	flip := func(b []byte) { b[0] ^= 1 }
	r2, s2, n2, sec2 := root, sid, nonce, append([]byte(nil), secret...)
	flip(r2[:])
	flip(s2[:])
	flip(n2[:])
	flip(sec2)
	for name, w := range map[string][4]string{
		"root":   Words(r2, sid, secret, nonce),
		"sid":    Words(root, s2, secret, nonce),
		"secret": Words(root, sid, sec2, nonce),
		"nonce":  Words(root, sid, secret, n2),
	} {
		if w == base {
			t.Errorf("a change of %s leaves the words %v", name, w)
		}
	}
}

// Show: the QR carries sid, secret and the machine key's fingerprint, all
// in the fragment (RFC 3986 3.5: no web server sees them).
func TestQRURLRoundTrip(t *testing.T) {
	t.Parallel()
	k := edKey(t)
	q, err := NewQR("relay.example", k.Public())
	if err != nil {
		t.Fatal(err)
	}
	u := q.URL()
	pre, frag, ok := strings.Cut(u, "#")
	if !ok || pre != "https://relay.example/p" || len(frag) != 22+1+22+1+43 {
		t.Fatalf("url %q", u)
	}
	fp, _ := Fingerprint(k.Public())
	if q.FP != fp {
		t.Fatal("QR fp is not the machine key's")
	}
	back, err := ParseURL(u)
	if err != nil || back != q {
		t.Fatalf("ParseURL: %v %+v", err, back)
	}
	q2, _ := NewQR("relay.example", k.Public())
	if q2.SID == q.SID || q2.Secret == q.Secret {
		t.Fatal("two QRs share a sid or a secret")
	}
	for _, bad := range []string{
		"http://relay.example/p#" + frag,
		"https://relay.example/x#" + frag,
		"https://relay.example/p?" + frag,
		"https://relay.example/p#" + frag + "A",
		"https://relay.example/p#" + strings.Replace(frag, ".", "", 1),
		"https://relay.example/p#" + frag[:len(frag)-1] + "=",
	} {
		if _, err := ParseURL(bad); err == nil {
			t.Errorf("ParseURL(%q) took it", bad)
		}
	}
}

// TestQRVersionAndNoEcho: the pairing QR's path letter is its version: /p
// today, another letter a newer nfltr's (the update refusal naming nfltr
// update); no refusal ever quotes the input, whose secret would reach logs
// or the screen (F1).
func TestQRVersionAndNoEcho(t *testing.T) {
	t.Parallel()
	q, err := NewQR("relay.example", edKey(t).Public())
	if err != nil {
		t.Fatal(err)
	}
	u := q.URL()
	_, frag, _ := strings.Cut(u, "#")
	sid, secret := b64.EncodeToString(q.SID[:]), b64.EncodeToString(q.Secret[:])
	for _, in := range []string{"https://relay.example/q#" + frag, "https://relay.example/v#2." + frag, "https://relay.example/x#" + frag + ".more"} {
		_, err := ParseURL(in)
		if err == nil || !strings.Contains(err.Error(), "nfltr update") {
			t.Errorf("ParseURL(newer form %q): %v, want the update refusal", in, err)
		}
	}
	for _, in := range []string{
		"https://relay.example/x#" + frag, "https://relay.example/p#" + frag + ".", "https://relay.example/p#" + frag + "A",
		"https://relay.example/s#" + frag, "https://relay.example/l#" + frag, "https://relay.example/P#" + frag,
		"http://relay.example/p#" + frag, "https://relay.example/p?" + frag, " " + u, u + "\n", "https://relay.example/p#" + sid + "." + secret,
		"https://" + secret + "/p#" + frag + "=",
	} {
		if _, err := ParseURL(in); err == nil {
			t.Errorf("ParseURL(%q) took it", in)
		} else if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), sid) || strings.Contains(err.Error(), frag) {
			t.Errorf("ParseURL's refusal quotes the input (its secret): %v", err)
		}
	}
}

// fixture: one honest session, computer and phone over the fake port.
type fixture struct {
	machine ed25519.PrivateKey
	root    *ecdsa.PrivateKey
	qr      QR
	comp    *Computer
	phone   *Phone
	now     time.Time
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{machine: edKey(t), root: p256(t), now: time.Now()} // Run's deadline is Exp on the real clock
	q, err := NewQR("relay.example", f.machine.Public())
	if err != nil {
		t.Fatal(err)
	}
	f.qr = q
	f.comp = &Computer{Key: f.machine, Hostname: "mac-mini", OS: "macOS",
		SID: q.SID, Secret: q.Secret[:], Exp: f.now.Add(Life), Now: func() time.Time { return f.now }}
	fp := q.FP
	f.phone = &Phone{SID: q.SID, Secret: q.Secret[:], FP: &fp, Org: "acme", Root: f.root.Public()}
	return f
}

func (f *fixture) bundle(t *testing.T) Bundle {
	rfp, _ := Fingerprint(f.root.Public())
	return Bundle{Org: "acme", RootFP: rfp[:], RecoveryFP: seq(1, 32), Relay: "relay.example",
		Person: "alice@example.com", LogPos: 42}
}

func runComputer(ctx context.Context, c *Computer, ch Channel) <-chan result {
	done := make(chan result, 1)
	go func() {
		p, err := c.Run(ctx, ch)
		done <- result{p, err}
	}()
	return done
}

type result struct {
	p   *Pending
	err error
}

// The honest run (Offer then Deliver): both sides show the same four
// words, and the computer holds the bundle of the root it took as commit.
func TestPairHonestRunSameWords(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	cc, pc := pipes()
	done := runComputer(ctx, f.comp, cc)
	off, err := f.phone.ReadOffer(ctx, pc)
	if err != nil {
		t.Fatal(err)
	}
	if off.Offer.Hostname != "mac-mini" || off.Offer.OS != "macOS" {
		t.Fatalf("offer %+v", off.Offer)
	}
	words, err := f.phone.Commit(ctx, pc, off)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.phone.SendBundle(ctx, pc, f.bundle(t)); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	if r.p.Words != words {
		t.Fatalf("computer %v, phone %v", r.p.Words, words)
	}
	if r.p.Bundle.Person != "alice@example.com" || r.p.Bundle.LogPos != 42 {
		t.Fatalf("bundle %+v", r.p.Bundle)
	}
	if !f.root.PublicKey.Equal(r.p.Root) {
		t.Fatal("pending root is not the committed one")
	}
}

// ShownComputerOnly (pair_qr.pv NOT:no-fp, PairQr mutant no-fp): the phone
// refuses an offered key whose SHA-256 is not the QR's fingerprint.
func TestShownComputerOnlyFingerprintMismatchRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cc, pc := pipes()
	other := edKey(t)
	f.comp.Key = other // the attacker's computer, cx, answers the QR
	done := runComputer(ctx, f.comp, cc)
	_, err := f.phone.ReadOffer(ctx, pc)
	if !errors.Is(err, ErrFingerprint) {
		t.Fatalf("ReadOffer: %v, want ErrFingerprint", err)
	}
	if !strings.Contains(err.Error(), "do not confirm on the computer") {
		t.Errorf("refusal names no next step: %v", err)
	}
	cancelAndWait(cancel, done)
}

// The code path: no QR fingerprint; the phone shows the four words of the
// offered key's fingerprint for the person to compare with the screen.
func TestCodePathShowsFingerprintWords(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.phone.FP = nil
	ctx, cancel := context.WithCancel(t.Context())
	cc, pc := pipes()
	done := runComputer(ctx, f.comp, cc)
	off, err := f.phone.ReadOffer(ctx, pc)
	if err != nil {
		t.Fatal(err)
	}
	if off.FPWords != FPWords(f.qr.FP) {
		t.Fatalf("phone shows %v, the computer %v", off.FPWords, FPWords(f.qr.FP))
	}
	cancelAndWait(cancel, done)
}

// cancelAndWait ends a computer still waiting and waits for it.
func cancelAndWait(cancel context.CancelFunc, done <-chan result) {
	cancel()
	<-done
}

func mustSPKI(t *testing.T, k crypto.PublicKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// comp drives the computer side by hand, as the attacker on the claimer's
// side: it reads the OFFER and returns the channel's other end.
func compByHand(t *testing.T, f *fixture) (*pipe, <-chan result, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	cc, pc := pipes()
	done := runComputer(ctx, f.comp, cc)
	if typ, _, err := pc.Recv(ctx); err != nil || typ != RecOffer {
		t.Fatalf("first record %q %v", typ, err)
	}
	return pc, done, cancel
}

func send(t *testing.T, p *pipe, typ RecType, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Send(t.Context(), typ, b); err != nil {
		t.Fatal(err)
	}
}

func commitOf(t *testing.T, k crypto.PublicKey, org string) Commit {
	c, err := NewCommit(org, k)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Mutant reveal-first (PairQr RevealEarly, pair_qr.pv NOT:reveal-first):
// the computer reveals no nonce before a COMMIT; any other record first
// ends the session.
func TestRevealFirstNoRevealBeforeCommit(t *testing.T) {
	t.Parallel()
	for _, typ := range []RecType{RecBundle, RecReveal, RecOffer, "JUNK"} {
		f := newFixture(t)
		pc, done, cancel := compByHand(t, f)
		send(t, pc, typ, f.bundle(t))
		r := <-done
		cancel()
		if !errors.Is(r.err, ErrNoCommit) {
			t.Errorf("%s first: %v, want ErrNoCommit", typ, r.err)
		}
		if len(pc.in) != 0 {
			t.Errorf("%s first: the computer sent a record", typ)
		}
	}
}

// Mutant recommit (PairQr Recommit): one COMMIT per session; a second ends
// it, even one of the same root.
func TestRecommitSecondCommitEndsSession(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	pc, done, cancel := compByHand(t, f)
	defer cancel()
	send(t, pc, RecCommit, commitOf(t, f.root.Public(), "acme"))
	if typ, _, err := pc.Recv(t.Context()); err != nil || typ != RecReveal {
		t.Fatalf("after commit: %q %v", typ, err)
	}
	send(t, pc, RecCommit, commitOf(t, p256(t).Public(), "evil"))
	if r := <-done; !errors.Is(r.err, ErrRecommit) {
		t.Fatalf("second commit: %v, want ErrRecommit", r.err)
	}
}

// Deliver takes only cmt[s]'s root (pair_qr.pv `=opk`): a BUNDLE of
// another root than the committed one, or of another org, is refused.
func TestBundleOfOtherRootRefused(t *testing.T) {
	t.Parallel()
	for name, mod := range map[string]func(*Bundle){
		"root": func(b *Bundle) { b.RootFP = seq(9, 32) },
		"org":  func(b *Bundle) { b.Org = "evil" },
	} {
		f := newFixture(t)
		pc, done, cancel := compByHand(t, f)
		send(t, pc, RecCommit, commitOf(t, f.root.Public(), "acme"))
		_, _, _ = pc.Recv(t.Context())
		b := f.bundle(t)
		mod(&b)
		send(t, pc, RecBundle, b)
		r := <-done
		cancel()
		if !errors.Is(r.err, ErrBundleRoot) {
			t.Errorf("bundle of another %s: %v, want ErrBundleRoot", name, r.err)
		}
		if r.err != nil && !strings.Contains(r.err.Error(), "nfltr up") {
			t.Errorf("refusal names no next step: %v", r.err)
		}
	}
}

// Mutant unsigned-reveal (pair_qr.pv NOT:unsigned-reveal): the phone
// refuses a REVEAL whose signature is not the offered key's over
// "nfltr-pair-reveal-v1\0 || sid || nonce".
func TestUnsignedRevealRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	cc, pc := pipes()
	// the attacker (QR secret in hand) poses as the computer: the honest
	// key's offer, a nonce of its choosing, signed by another key or
	// over another session
	off, _ := json.Marshal(mustOffer(t, f.machine.Public()))
	_ = cc.Send(ctx, RecOffer, off)
	o, err := f.phone.ReadOffer(ctx, pc)
	if err != nil {
		t.Fatal(err)
	}
	for name, sig := range map[string]func(n []byte) []byte{
		"other key":     func(n []byte) []byte { return signReveal(t, edKey(t), f.qr.SID[:], n) },
		"other session": func(n []byte) []byte { return signReveal(t, f.machine, seq(0, 16), n) },
		"none":          func(n []byte) []byte { return nil },
	} {
		n := seq(7, 16)
		b, _ := json.Marshal(Reveal{Nonce: n, Sig: sig(n)})
		_ = cc.Send(ctx, RecReveal, b)
		_, err := f.phone.Commit(ctx, pc, o)
		if !errors.Is(err, ErrRevealSig) {
			t.Errorf("%s: %v, want ErrRevealSig", name, err)
		}
		_, _, _ = cc.Recv(ctx) // the commit
	}
}

func mustOffer(t *testing.T, k crypto.PublicKey) Offer {
	o, err := NewOffer(k, "mac-mini", "macOS")
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func signReveal(t *testing.T, k ed25519.PrivateKey, sid, n []byte) []byte {
	sum := sha256.Sum256(append(append([]byte(revealDomain), sid...), n...))
	return ed25519.Sign(k, sum[:])
}

// The machine key is the org's machine key type, Ed25519 (relay
// org/orgenrol; the issuer certifies no other): an offer of any other key
// is refused (the REVEAL check needs it).
func TestOfferNonEd25519Refused(t *testing.T) {
	t.Parallel()
	pub := p256(t).Public()
	f := newFixture(t)
	f.phone.FP = nil
	cc, pc := pipes()
	der := mustSPKI(t, pub)
	b, _ := json.Marshal(Offer{Key: der, Hostname: "x", OS: "y"})
	_ = cc.Send(t.Context(), RecOffer, b)
	if _, err := f.phone.ReadOffer(t.Context(), pc); err == nil {
		t.Fatal("a P-256 machine key offered: taken")
	}
}

// ExpiredNeverEnrols on the computer's own timer (PairQr Offer and Deliver
// need now <= Exp): after Life it reveals no nonce and takes no bundle.
func TestExpiredNoRevealNoBundle(t *testing.T) {
	t.Parallel()
	t.Run("commit late", func(t *testing.T) {
		f := newFixture(t)
		pc, done, cancel := compByHand(t, f)
		defer cancel()
		f.now = f.now.Add(Life + time.Second)
		send(t, pc, RecCommit, commitOf(t, f.root.Public(), "acme"))
		select {
		case r := <-done:
			if !errors.Is(r.err, ErrExpired) {
				t.Fatalf("late commit: %v, want ErrExpired", r.err)
			}
		case <-pc.in:
			t.Fatal("a reveal after expiry")
		}
	})
	t.Run("bundle late", func(t *testing.T) {
		f := newFixture(t)
		pc, done, cancel := compByHand(t, f)
		defer cancel()
		send(t, pc, RecCommit, commitOf(t, f.root.Public(), "acme"))
		_, _, _ = pc.Recv(t.Context())
		f.now = f.now.Add(Life + time.Second)
		send(t, pc, RecBundle, f.bundle(t))
		if r := <-done; !errors.Is(r.err, ErrExpired) {
			t.Fatalf("late bundle: %v, want ErrExpired", r.err)
		}
	})
	t.Run("silence", func(t *testing.T) {
		f := newFixture(t)
		f.comp.Exp = time.Now().Add(20 * time.Millisecond) // the real clock bounds a blocked wait
		f.comp.Now = time.Now
		_, done, cancel := compByHand(t, f)
		defer cancel()
		if r := <-done; !errors.Is(r.err, ErrExpired) {
			t.Fatalf("no commit until exp: %v, want ErrExpired", r.err)
		}
	})
}

// Every computer-side refusal leaves it not joined and names the next
// step: a fresh QR.
func TestComputerRefusalsNameNextStep(t *testing.T) {
	t.Parallel()
	for _, err := range []error{ErrNoCommit, ErrRecommit, ErrBundleRoot, ErrExpired, ErrRecord} {
		if !strings.HasSuffix(err.Error(), "not joined. For a fresh QR: nfltr up") {
			t.Errorf("%q names no next step", err)
		}
	}
	for _, err := range []error{ErrFingerprint, ErrRevealSig} {
		if !strings.Contains(err.Error(), "do not confirm on the computer") {
			t.Errorf("%q names no next step", err)
		}
	}
}
