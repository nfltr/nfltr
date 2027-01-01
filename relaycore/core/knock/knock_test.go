// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package knock

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relaycore/core/pluspass"
)

const host = "relay.test"

// src0 is the source the tests park and knock from unless they name another.
var src0 = netip.MustParseAddr("192.0.2.1")

type pushes struct {
	mu     sync.Mutex
	tokens []string
}

func (p *pushes) Push(_ context.Context, token Token) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokens = append(p.tokens, token.Type+":"+string(token.Value))
	return nil
}

func (p *pushes) n() int { p.mu.Lock(); defer p.mu.Unlock(); return len(p.tokens) }

// parked is a store with one parked share (rid, proof) and its pushes.
func parked(t *testing.T, s Settings) (*Store, RID, []byte, *pushes) {
	t.Helper()
	l, _, err := nf1.Mint(host)
	if err != nil {
		t.Fatal(err)
	}
	p := &pushes{}
	st := New(s, []string{host}, p)
	rid, proof := l.Address().RID, l.RegistrationProof()
	if err := st.Park(t.Context(), src0, rid, proof, fcm("tok"), nil); err != nil {
		t.Fatal(err)
	}
	return st, rid, proof, p
}

func contact(b byte) Contact { return Contact{b} }

func fcm(v string) Token { return Token{Type: "fcm", Value: []byte(v)} }

// got is ch's result, or an error after 5 s (a waiter never woken).
func got(ch <-chan error) error {
	select {
	case err := <-ch:
		return err
	case <-stalltest.After(5 * time.Second): //realclock: real-socket smoke (TestHTTP waits over httptest); only a waiter never woken reaches it
		return errors.New("the waiter was not woken within 5 s")
	}
}

func waitAsync(st *Store, rid RID, c Contact) <-chan error {
	ch := make(chan error, 1)
	go func() { ch <- st.Wait(context.Background(), rid, c) }()
	return ch
}

// TestAnswerWakesOnlyTheKnocker: spec OnlyKnocker; the answer wakes the
// receiver on its contact, another waiter stays, and the request leaves
// Pending; the new request pushed the token once (spec WitnessPushed).
func TestAnswerWakesOnlyTheKnocker(t *testing.T) {
	t.Parallel()
	st, rid, proof, p := parked(t, DefaultSettings)
	for _, c := range []Contact{contact(1), contact(2)} {
		if _, err := st.Knock(t.Context(), src0, rid, c); err != nil {
			t.Fatal(err)
		}
	}
	if p.n() != 2 {
		t.Fatalf("pushes %d, want 2", p.n())
	}
	w1 := waitAsync(st, rid, contact(1))
	if err := st.Answer(rid, proof, contact(1)); err != nil {
		t.Fatal(err)
	}
	if err := got(w1); err != nil {
		t.Fatalf("knocker: %v", err)
	}
	st.mu.Lock()
	r2 := st.shares[rid].reqs[contact(2)]
	st.mu.Unlock()
	select { // the other receiver's wake-up, read where Answer would close it
	case <-r2.woken:
		t.Fatal("the other receiver was woken")
	default:
	}
	cs, err := st.Pending(rid, proof)
	if err != nil || len(cs) != 1 || cs[0] != contact(2) {
		t.Fatalf("pending %v, %v; want contact 2 alone", cs, err)
	}
	if err := st.Answer(rid, proof, contact(1)); !errors.Is(err, ErrGone) {
		t.Fatalf("second answer: %v, want ErrGone", err)
	}
}

// TestAnswerBeforeWait: a receiver whose wait comes after the answer is
// still woken (no lost wake-up).
func TestAnswerBeforeWait(t *testing.T) {
	t.Parallel()
	st, rid, proof, _ := parked(t, DefaultSettings)
	if _, err := st.Knock(t.Context(), src0, rid, contact(1)); err != nil {
		t.Fatal(err)
	}
	if err := st.Answer(rid, proof, contact(1)); err != nil {
		t.Fatal(err)
	}
	if err := st.Wait(t.Context(), rid, contact(1)); err != nil {
		t.Fatalf("wait after the answer: %v", err)
	}
}

// TestRequestExpires: spec WithinTTL; a request is gone at its TTL: its
// waiter gets ErrGone, the sender no longer lists or answers it.
func TestRequestExpires(t *testing.T) {
	t.Parallel()
	s := DefaultSettings
	s.TTL = 100 * time.Millisecond
	st, rid, proof, _ := parked(t, s)
	if _, err := st.Knock(t.Context(), src0, rid, contact(1)); err != nil {
		t.Fatal(err)
	}
	if err := st.Wait(t.Context(), rid, contact(1)); !errors.Is(err, ErrGone) {
		t.Fatalf("wait past the TTL: %v, want ErrGone", err)
	}
	if cs, err := st.Pending(rid, proof); err != nil || len(cs) != 0 {
		t.Fatalf("pending past the TTL: %v, %v", cs, err)
	}
	if err := st.Answer(rid, proof, contact(1)); !errors.Is(err, ErrGone) {
		t.Fatalf("answer past the TTL: %v, want ErrGone", err)
	}
}

// TestDuplicateKnockKeepsOne: spec OneKnock; the same contact again keeps
// its request and expiry and pushes nothing more.
func TestDuplicateKnockKeepsOne(t *testing.T) {
	t.Parallel()
	st, rid, proof, p := parked(t, DefaultSettings)
	u1, err := st.Knock(t.Context(), src0, rid, contact(1))
	if err != nil {
		t.Fatal(err)
	}
	u2, err := st.Knock(t.Context(), src0, rid, contact(1))
	if err != nil || !u2.Equal(u1) {
		t.Fatalf("duplicate: %v, %v; want the first expiry %v", u2, err, u1)
	}
	if cs, _ := st.Pending(rid, proof); len(cs) != 1 || p.n() != 1 {
		t.Fatalf("pending %d, pushes %d; want 1, 1", len(cs), p.n())
	}
}

// TestKnockCap: spec Capped; past Cap pending requests a share refuses.
func TestKnockCap(t *testing.T) {
	t.Parallel()
	s := DefaultSettings
	s.Cap = 2
	st, rid, _, _ := parked(t, s)
	for i := range byte(2) {
		if _, err := st.Knock(t.Context(), src0, rid, contact(i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.Knock(t.Context(), src0, rid, contact(9)); !errors.Is(err, ErrBusy) {
		t.Fatalf("past the cap: %v, want ErrBusy", err)
	}
}

// TestRevoke: spec RevokedClosed; revoke wakes waiters with ErrGone and
// the share takes no knock after.
func TestRevoke(t *testing.T) {
	t.Parallel()
	st, rid, proof, _ := parked(t, DefaultSettings)
	if _, err := st.Knock(t.Context(), src0, rid, contact(1)); err != nil {
		t.Fatal(err)
	}
	w := waitAsync(st, rid, contact(1))
	if err := st.Revoke(rid, proof); err != nil {
		t.Fatal(err)
	}
	if err := got(w); !errors.Is(err, ErrGone) {
		t.Fatalf("waiter on revoke: %v, want ErrGone", err)
	}
	if _, err := st.Knock(t.Context(), src0, rid, contact(2)); !errors.Is(err, ErrNoShare) {
		t.Fatalf("knock after revoke: %v, want ErrNoShare", err)
	}
}

// TestOwnerNeedsProof: only the address key's holder parks, lists,
// answers or revokes: another address's proof, or none, is refused.
func TestOwnerNeedsProof(t *testing.T) {
	t.Parallel()
	st, rid, _, _ := parked(t, DefaultSettings)
	other, _, err := nf1.Mint(host)
	if err != nil {
		t.Fatal(err)
	}
	for _, proof := range [][]byte{nil, other.RegistrationProof()} {
		if err := st.Park(t.Context(), src0, rid, proof, fcm("evil"), nil); !errors.Is(err, ErrProof) {
			t.Errorf("park: %v", err)
		}
		if _, err := st.Pending(rid, proof); !errors.Is(err, ErrProof) {
			t.Errorf("pending: %v", err)
		}
		if err := st.Answer(rid, proof, contact(1)); !errors.Is(err, ErrProof) {
			t.Errorf("answer: %v", err)
		}
		if err := st.Revoke(rid, proof); !errors.Is(err, ErrProof) {
			t.Errorf("revoke: %v", err)
		}
	}
	// A proof for another relay host does not hold here.
	l, _, err := nf1.Mint("other.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Park(t.Context(), src0, l.Address().RID, l.RegistrationProof(), Token{}, nil); !errors.Is(err, ErrProof) {
		t.Errorf("another relay's proof: %v", err)
	}
}

// TestUnparkedRefused: a knock at an address never parked is ErrNoShare.
func TestUnparkedRefused(t *testing.T) {
	t.Parallel()
	st := New(DefaultSettings, []string{host}, nil)
	if _, err := st.Knock(t.Context(), src0, RID{1}, contact(1)); !errors.Is(err, ErrNoShare) {
		t.Fatalf("%v, want ErrNoShare", err)
	}
}

// TestHTTP: the client over the relay's handler, each refusal mapped back
// to its error; a wait held past Hold answers 202 and the client waits on.
func TestHTTP(t *testing.T) {
	//serial: sets the package's Hold
	//realclock: real-socket smoke (httptest server, held waits)
	st, rid, proof, _ := parked(t, DefaultSettings)
	srv := httptest.NewServer(st)
	defer srv.Close()
	c := &Client{Base: srv.URL, HTTP: srv.Client()}
	hold := Hold
	Hold = 50 * time.Millisecond
	defer func() { Hold = hold }()
	if err := c.Park(t.Context(), rid, proof, fcm("tok2"), nil); err != nil {
		t.Fatal(err)
	}
	ct, until, err := c.Knock(t.Context(), rid)
	if err != nil || time.Until(until) <= 0 {
		t.Fatalf("knock: %v, %v", until, err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait(t.Context(), rid, ct) }()
	time.Sleep(200 * time.Millisecond) // several held waits
	cs, err := c.Pending(t.Context(), rid, proof)
	if err != nil || len(cs) != 1 || cs[0] != ct {
		t.Fatalf("pending %v, %v", cs, err)
	}
	if err := c.Answer(t.Context(), rid, proof, ct); err != nil {
		t.Fatal(err)
	}
	if err := got(done); err != nil {
		t.Fatalf("wait: %v", err)
	}
	if err := c.Answer(t.Context(), rid, nil, ct); !errors.Is(err, ErrProof) {
		t.Fatalf("answer without proof: %v, want ErrProof", err)
	}
	if err := c.Revoke(t.Context(), rid, proof); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Knock(t.Context(), rid); !errors.Is(err, ErrNoShare) {
		t.Fatalf("knock after revoke: %v, want ErrNoShare", err)
	}
}

// mint is a fresh address's rid and registration proof at host.
func mint(t *testing.T) (RID, []byte) {
	t.Helper()
	l, _, err := nf1.Mint(host)
	if err != nil {
		t.Fatal(err)
	}
	return l.Address().RID, l.RegistrationProof()
}

// TestSourceFloodRefused: one source (an IPv4 address, an IPv6 /64) keeps
// at most PerSource shares parked, so it cannot fill the relay's Shares
// cap: its flood is refused with ErrSourceFull while another source still
// parks; a re-park of its own share is no new share, and a revoke frees
// its place.
func TestSourceFloodRefused(t *testing.T) {
	t.Parallel()
	s := DefaultSettings
	s.Shares, s.PerSource = 100, 3
	st := New(s, []string{host}, nil)
	a := []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")} // one /64
	var rids []RID
	var proofs [][]byte
	n := 0
	for ; n < s.Shares; n++ {
		rid, proof := mint(t)
		err := st.Park(t.Context(), a[n%2], rid, proof, Token{}, nil)
		if errors.Is(err, ErrSourceFull) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		rids, proofs = append(rids, rid), append(proofs, proof)
	}
	if n != s.PerSource {
		t.Fatalf("one source parked %d shares, want %d then ErrSourceFull", n, s.PerSource)
	}
	if err := st.Park(t.Context(), a[0], rids[0], proofs[0], fcm("again"), nil); err != nil {
		t.Fatalf("re-park of its own share: %v", err)
	}
	rid, proof := mint(t)
	if err := st.Park(t.Context(), netip.MustParseAddr("198.51.100.7"), rid, proof, Token{}, nil); err != nil {
		t.Fatalf("another source while the first is full: %v", err)
	}
	if err := st.Revoke(rids[1], proofs[1]); err != nil {
		t.Fatal(err)
	}
	rid, proof = mint(t)
	if err := st.Park(t.Context(), a[1], rid, proof, Token{}, nil); err != nil {
		t.Fatalf("after a revoke frees a place: %v", err)
	}
}

// TestSourceRateLimit: parks and knocks from one source draw on one token
// bucket (SourceRate, SourceBurst): past it the source is refused with
// ErrSlow while another source still knocks.
func TestSourceRateLimit(t *testing.T) {
	t.Parallel()
	s := DefaultSettings
	s.SourceRate, s.SourceBurst = 1e-9, 4
	st, rid, _, _ := parked(t, s) // the park took one token from src0
	for i := range byte(3) {
		if _, err := st.Knock(t.Context(), src0, rid, contact(i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.Knock(t.Context(), src0, rid, contact(9)); !errors.Is(err, ErrSlow) {
		t.Fatalf("past the burst: %v, want ErrSlow", err)
	}
	r2, p2 := mint(t)
	if err := st.Park(t.Context(), src0, r2, p2, Token{}, nil); !errors.Is(err, ErrSlow) {
		t.Fatalf("park past the burst: %v, want ErrSlow", err)
	}
	if _, err := st.Knock(t.Context(), netip.MustParseAddr("198.51.100.7"), rid, contact(9)); err != nil {
		t.Fatalf("another source: %v", err)
	}
}

// TestHTTPSourceRefusals: over HTTP the source is the request's remote
// address, and ErrSlow comes back as ErrSlow, not as ErrBusy (both 429).
func TestHTTPSourceRefusals(t *testing.T) {
	t.Parallel()
	s := DefaultSettings
	s.SourceRate, s.SourceBurst = 1e-9, 1
	st := New(s, []string{host}, nil)
	srv := httptest.NewServer(st)
	defer srv.Close()
	c := &Client{Base: srv.URL, HTTP: srv.Client()}
	rid, proof := mint(t)
	if err := c.Park(t.Context(), rid, proof, Token{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Knock(t.Context(), rid); !errors.Is(err, ErrSlow) {
		t.Fatalf("knock past the burst: %v, want ErrSlow", err)
	}
}

type passPlay struct{}

func (passPlay) Purchase(_ context.Context, product, token string) (pluspass.Purchase, error) {
	return pluspass.Purchase{ID: token, Product: product, Active: true, Ends: time.Now().Add(30 * 24 * time.Hour)}, nil
}

// passes is a relay's Plus pass check, spending at an issuer whose spent
// set is in memory, and n passes for it.
func passes(t *testing.T, n int) (*pluspass.Verifier, [][]byte) {
	t.Helper()
	k, err := pluspass.NewSignKey("plus", 1, time.Now().Add(30*24*time.Hour), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	l, _ := pluspass.OpenLedger("")
	is := pluspass.NewIssuer(map[string]pluspass.Store{"play": passPlay{}}, map[string]map[string]string{"play": {"plus": "plus"}}, l, map[string]int{"plus": 20}, k)
	blinded, ps, err := pluspass.Request(k.Key, n)
	if err != nil {
		t.Fatal(err)
	}
	_, sigs, err := is.Issue(t.Context(), "play", "plus", "order-1", k.Key.ID(), blinded)
	if err != nil {
		t.Fatal(err)
	}
	var toks [][]byte
	for i, sg := range sigs {
		tok, err := ps[i].Finalize(sg)
		if err != nil {
			t.Fatal(err)
		}
		toks = append(toks, tok)
	}
	sp, _ := pluspass.OpenSpent("")
	if err := is.UseSpent(sp); err != nil {
		t.Fatal(err)
	}
	v, err := pluspass.NewVerifier([]pluspass.Key{k.Key}, is)
	if err != nil {
		t.Fatal(err)
	}
	return v, toks
}

// alive reports whether rid's share takes a knock at the store's now.
func alive(t *testing.T, st *Store, rid RID, c byte) bool {
	t.Helper()
	_, err := st.Knock(t.Context(), src0, rid, contact(c))
	if err != nil && !errors.Is(err, ErrNoShare) {
		t.Fatal(err)
	}
	return err == nil
}

// TestParkLifetime: a free park lasts ParkTTL (24 h); a park with a Plus
// pass the relay checks and spends lasts PlusParkTTL (7 days), the
// lifetime set by the relay from the pass, never by the client; a free
// re-park does not shorten it; a spent or forged pass, or one at a relay
// that takes none, parks nothing.
func TestParkLifetime(t *testing.T) {
	t.Parallel()
	if DefaultSettings.ParkTTL != 24*time.Hour || DefaultSettings.PlusParkTTL != 7*24*time.Hour {
		t.Fatalf("lifetimes %v, %v; want 24 h free, 7 days Plus", DefaultSettings.ParkTTL, DefaultSettings.PlusParkTTL)
	}
	v, toks := passes(t, 1)
	t0 := time.Now()
	clk := t0
	st := New(DefaultSettings, []string{host}, nil)
	st.Passes, st.now = v, func() time.Time { return clk }
	free, fp := mint(t)
	plus, pp := mint(t)
	if err := st.Park(t.Context(), src0, free, fp, Token{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.Park(t.Context(), src0, plus, pp, Token{}, toks[0]); err != nil {
		t.Fatalf("park with a pass: %v", err)
	}
	if err := st.Park(t.Context(), src0, plus, pp, Token{}, nil); err != nil { // the sender restarts: a free re-park
		t.Fatal(err)
	}
	clk = t0.Add(24*time.Hour - time.Second)
	if !alive(t, st, free, 1) || !alive(t, st, plus, 1) {
		t.Fatal("both shares should be parked just under 24 h")
	}
	clk = t0.Add(24 * time.Hour)
	if alive(t, st, free, 2) {
		t.Fatal("a free park outlived 24 h")
	}
	clk = t0.Add(7*24*time.Hour - time.Second)
	if !alive(t, st, plus, 3) {
		t.Fatal("a Plus park ended before 7 days")
	}
	clk = t0.Add(7 * 24 * time.Hour)
	if alive(t, st, plus, 4) {
		t.Fatal("a Plus park outlived 7 days")
	}

	clk = t0
	again, ap := mint(t)
	if err := st.Park(t.Context(), src0, again, ap, Token{}, toks[0]); !errors.Is(err, ErrPass) {
		t.Fatalf("a spent pass: %v, want ErrPass", err)
	}
	if err := st.Park(t.Context(), src0, again, ap, Token{}, []byte("forged")); !errors.Is(err, ErrPass) {
		t.Fatalf("a forged pass: %v, want ErrPass", err)
	}
	if alive(t, st, again, 5) {
		t.Fatal("a refused pass parked the share")
	}
	none := New(DefaultSettings, []string{host}, nil)
	if err := none.Park(t.Context(), src0, again, ap, Token{}, toks[0]); !errors.Is(err, ErrPass) {
		t.Fatalf("a relay that takes no passes: %v, want ErrPass", err)
	}
}

// TestHTTPPass: a pass reaches the store over HTTP and its refusal comes
// back as ErrPass.
func TestHTTPPass(t *testing.T) {
	t.Parallel()
	v, toks := passes(t, 1)
	st := New(DefaultSettings, []string{host}, nil)
	st.Passes = v
	srv := httptest.NewServer(st)
	defer srv.Close()
	c := &Client{Base: srv.URL, HTTP: srv.Client()}
	rid, proof := mint(t)
	if err := c.Park(t.Context(), rid, proof, Token{}, toks[0]); err != nil {
		t.Fatal(err)
	}
	r2, p2 := mint(t)
	if err := c.Park(t.Context(), r2, p2, Token{}, toks[0]); !errors.Is(err, ErrPass) {
		t.Fatalf("a spent pass: %v, want ErrPass", err)
	}
}

// TestTokenTyped: a push token is an opaque value of a type the relay
// takes (fcm, apns) of 1 to Settings.Token bytes, any length in between;
// another type, an empty value or a longer one is refused and parks
// nothing; the push hands the sender's push provider the type and the
// value as parked, byte for byte (over HTTP too).
func TestTokenTyped(t *testing.T) {
	t.Parallel()
	st, rid, proof, p := parked(t, DefaultSettings)
	for _, bad := range []Token{{Type: "sms", Value: []byte("x")}, {Type: "fcm"}, {Value: []byte("x")}, {Type: "apns", Value: make([]byte, DefaultSettings.Token+1)}} {
		r2, p2 := mint(t)
		if err := st.Park(t.Context(), src0, r2, p2, bad, nil); !errors.Is(err, ErrToken) {
			t.Errorf("token %q (%d bytes): %v, want ErrToken", bad.Type, len(bad.Value), err)
		}
		if alive(t, st, r2, 1) {
			t.Errorf("a refused token %q parked the share", bad.Type)
		}
	}
	val := []byte{0, 0xff, 1}
	val = append(val, make([]byte, DefaultSettings.Token-3)...)
	srv := httptest.NewServer(st)
	defer srv.Close()
	c := &Client{Base: srv.URL, HTTP: srv.Client()}
	if err := c.Park(t.Context(), rid, proof, Token{Type: "apns", Value: val}, nil); err != nil {
		t.Fatalf("a %d-byte apns token: %v", len(val), err)
	}
	if _, _, err := c.Knock(t.Context(), rid); err != nil {
		t.Fatal(err)
	}
	if p.n() != 1 || p.tokens[0] != "apns:"+string(val) {
		t.Fatalf("pushed %d, first %.20q; want the apns token as parked", p.n(), p.tokens)
	}
	if err := c.Park(t.Context(), rid, proof, Token{Type: "sms", Value: []byte("x")}, nil); !errors.Is(err, ErrToken) {
		t.Fatalf("over HTTP, another type: %v, want ErrToken", err)
	}
}

// TestHTTPParkTokens: a park's token set whose critical type the relay
// does not know, or that does not follow the frame, is refused (400,
// "update", the reason) and parks nothing; an unknown optional type is
// skipped and the share parks free.
func TestHTTPParkTokens(t *testing.T) {
	t.Parallel()
	st := New(DefaultSettings, []string{host}, nil)
	srv := httptest.NewServer(st)
	defer srv.Close()
	park := func(set []byte) (int, reply, RID) {
		rid, proof := mint(t)
		m := owner(rid, proof)
		m.Tokens = base64.RawURLEncoding.EncodeToString(set)
		b, _ := json.Marshal(m)
		res, err := srv.Client().Post(srv.URL+Path+"park", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var rep reply
		_ = json.NewDecoder(res.Body).Decode(&rep)
		return res.StatusCode, rep, rid
	}
	for name, set := range map[string][]byte{"unknown critical": {0x80, 0x02, 0, 1, 7}, "cut": {0x80, 0x01, 0, 9, 7}} {
		code, rep, rid := park(set)
		if code != http.StatusBadRequest || rep.Code != "update" || !strings.Contains(rep.Error, "parked nothing") {
			t.Errorf("%s: %d %+v; want 400 update", name, code, rep)
		}
		if alive(t, st, rid, 1) {
			t.Errorf("%s: the refused park parked the share", name)
		}
	}
	if code, rep, rid := park([]byte{0, 2, 0, 1, 7}); code != http.StatusOK || !alive(t, st, rid, 1) {
		t.Fatalf("an unknown optional token: %d %+v; want a free park", code, rep)
	}
}
