// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pluspass

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cloudflare/circl/blindsign/blindrsa"
)

// The refusals of a pass (spec/PlusPass.tla Ask, Serve). Each names the
// one next step; the client drops the pass and opens with its next one (or
// without, at the free cap), except for ErrNotHere and ErrIssuerDown,
// where it keeps the pass.
var (
	ErrForged  = errors.New("this Plus pass is not signed by a published key; it was dropped: share again (the app fetches new passes)")
	ErrExpired = errors.New("this Plus pass's key has expired; it was dropped: share again (the app fetches new passes)")
	ErrSpent   = errors.New("this Plus pass was already used; it was dropped: share again (the app uses its next pass)")
	ErrFull    = errors.New("the issuer holds the most Plus passes it can for this key; share again in a minute")
	// ErrNotHere: this relay does not take the pass's tier
	// (nf1.anon.plus_tiers) or does not know its key yet (SetKeys;
	// spec/PlusPass.tla Ask "not here"): nothing
	// was spent and the client keeps the pass.
	ErrNotHere = errors.New("this relay does not take this Plus pass's tier; the pass was kept and nothing was spent: share again (the app opens on the next listed relay)")
	// ErrIssuerDown: the issuer did not answer the relay's spend (down,
	// unreachable, too slow; spec/PlusPass.tla Timeout): the relay fails
	// closed, opening nothing; the spend is idempotent per pass and share,
	// so the client keeps the pass and retries the same share.
	ErrIssuerDown = errors.New("the Plus pass issuer did not answer, so the share did not open and the pass was kept: share again in a minute (or share without a pass, at the free cap)")
	// ErrHeld: another relay holds this pass's share under a live lease
	// (spec/PlusPass.tla Serve "held"; a relay that went away holds it
	// until its lease runs out): nothing opened or spent, the client keeps
	// the pass and retries the same share.
	ErrHeld = errors.New("this share's Plus pass is held by another relay (one that went away holds it for up to 90 seconds); the pass was kept and nothing was spent: share again in a minute or two")
	// ErrLost: the issuer refused a relay's renewal (spec/PlusPass.tla
	// Renew): the share is not, or no longer, the relay's; it stops
	// carrying it.
	ErrLost = errors.New("the issuer no longer holds this share for this relay")
)

// Spender is the issuer's spend side (IssuerClient; an Issuer in tests),
// each call naming the relay process by its secret (relay): Spend
// spends a pass for a share (the record's tenure and the bytes the relay may
// carry in it, or a refusal above), Renew renews the relay's lease on it
// (naming its peer, zero: none) and books carry bytes for the tenure, End
// ends it with the bytes carried (finished: spent for good, else released).
type Spender interface {
	Spend(ctx context.Context, tok []byte, share [16]byte, relay [32]byte) (gen uint64, may int64, err error)
	Renew(ctx context.Context, tok []byte, share [16]byte, relay [32]byte, gen uint64, peer [32]byte, carry int64) error
	End(ctx context.Context, tok []byte, share [16]byte, relay [32]byte, gen uint64, carried int64, finished bool) error
}

// Verifier is a relay's pass check: the published keys, the tiers it takes
// and the issuer that holds the one spent set. A pass names no relay: any
// listed relay takes it.
type Verifier struct {
	mu     sync.Mutex
	keys   map[[32]byte]vkey
	tiers  map[string]bool // the tiers taken; nil: every key's
	listed bool            // its keys follow the signed list (SetKeys): one not here yet is no forgery
	issuer Spender
	secret [32]byte         // this relay process's, random: its holder id at the issuer is the sha256
	Now    func() time.Time // time.Now when nil
}

type vkey struct {
	Key
	v blindrsa.Verifier
}

func verifiers(keys []Key) (map[[32]byte]vkey, error) {
	m := map[[32]byte]vkey{}
	for _, k := range keys {
		pk, err := k.rsa()
		if err != nil {
			return nil, err
		}
		if k.Cap <= 0 {
			return nil, fmt.Errorf("pluspass: key %s/%d has no cap", k.Tier, k.Epoch)
		}
		vv, err := blindrsa.NewVerifier(variant, pk)
		if err != nil {
			return nil, err
		}
		m[k.ID()] = vkey{Key: k, v: vv}
	}
	return m, nil
}

// NewVerifier checks passes against keys and spends them at issuer.
func NewVerifier(keys []Key, issuer Spender) (*Verifier, error) {
	if issuer == nil {
		return nil, errors.New("pluspass: the relay has no issuer to spend passes at (nf1.anon.plus_issuer)")
	}
	m, err := verifiers(keys)
	if err != nil {
		return nil, err
	}
	v := &Verifier{keys: m, issuer: issuer}
	_, _ = rand.Read(v.secret[:]) // crypto/rand.Read never returns an error
	return v, nil
}

// ID is this relay process's id at the issuer: a holder names its peer by it.
func (v *Verifier) ID() [32]byte { return sha256.Sum256(v.secret[:]) }

// Accept sets the tiers whose passes the relay takes (nf1.anon.plus_tiers;
// none: every tier of its keys, the default). A tier no key has is
// refused, naming the keys' tiers, and changes nothing.
func (v *Verifier) Accept(tiers []string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	have := map[string]bool{}
	for _, k := range v.keys {
		have[k.Tier] = true
	}
	var m map[string]bool
	for _, t := range tiers {
		if !have[t] {
			names := make([]string, 0, len(have))
			for n := range have {
				names = append(names, n)
			}
			sort.Strings(names)
			return fmt.Errorf("pluspass: nf1.anon.plus_tiers names %q, a tier no key in nf1.anon.plus_keys has (they have: %s); name those, or unset plus_tiers to take every tier", t, strings.Join(names, ", "))
		}
		if m == nil {
			m = map[string]bool{}
		}
		m[t] = true
	}
	v.tiers = m
	return nil
}

// TakeOnly is Accept for a verifier whose keys come later (SetKeys).
func (v *Verifier) TakeOnly(tiers []string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.listed = true
	if len(tiers) > 0 {
		v.tiers = map[string]bool{}
		for _, t := range tiers {
			v.tiers[t] = true
		}
	}
}

// SetKeys makes keys, the signed list's newest, the published keys. From
// then on a pass of a key not among them is ErrNotHere, not ErrForged: the
// app may have read a newer list than this relay, and keeps the pass.
func (v *Verifier) SetKeys(keys []Key) error {
	m, err := verifiers(keys)
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.keys, v.listed = m, true
	return nil
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// check is a pass's signature under a published key whose epoch has not
// expired at now.
func check(keys map[[32]byte]vkey, tok []byte, now time.Time) (Parsed, vkey, error) {
	p, err := Parse(tok)
	if err != nil {
		return p, vkey{}, err
	}
	k, ok := keys[p.KeyID]
	if !ok || k.v.Verify(tok[:inputLen], tok[inputLen:]) != nil {
		return p, vkey{}, ErrForged
	}
	if !now.Before(k.Expires) {
		return p, vkey{}, ErrExpired
	}
	return p, k, nil
}

// Check is the relay's own look at a pass before it asks the issuer
// (spec/PlusPass.tla Ask): signed by a published key that has not
// expired, of a tier the relay takes (else ErrNotHere: nothing spent).
// It spends nothing and calls nothing.
func (v *Verifier) Check(tok []byte) (Key, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	p, k, err := check(v.keys, tok, v.now())
	if _, held := v.keys[p.KeyID]; errors.Is(err, ErrForged) && v.listed && !held {
		return Key{}, ErrNotHere
	}
	if err != nil {
		return Key{}, err
	}
	if v.tiers != nil && !v.tiers[k.Tier] {
		return Key{}, ErrNotHere
	}
	return k.Key, nil
}

// Spend spends a pass Check took for share at the issuer, this relay its
// holder: the record's tenure and the bytes it may carry only on the
// issuer's ok; no answer is ErrIssuerDown (fail closed).
func (v *Verifier) Spend(ctx context.Context, tok []byte, share [16]byte) (gen uint64, may int64, err error) {
	return v.issuer.Spend(ctx, tok, share, v.secret)
}

// Renew renews this relay's lease on share (tenure gen), naming peer (zero:
// none), and books carry bytes for the tenure.
func (v *Verifier) Renew(ctx context.Context, tok []byte, share [16]byte, gen uint64, peer [32]byte, carry int64) error {
	return v.issuer.Renew(ctx, tok, share, v.secret, gen, peer, carry)
}

// End tells the issuer share (tenure gen) ended here, the bytes carried and
// whether the pass's holder said the transfer finished.
func (v *Verifier) End(ctx context.Context, tok []byte, share [16]byte, gen uint64, carried int64, finished bool) error {
	return v.issuer.End(ctx, tok, share, v.secret, gen, carried, finished)
}

// SpendTimeout is how long a relay waits for the issuer's answer before
// it refuses the open with ErrIssuerDown.
const SpendTimeout = 5 * time.Second

// IssuerClient is a relay's Spender: POST spend at the issuer's URL
// (nf1.anon.plus_issuer).
type IssuerClient struct {
	URL  string       // the issuer's spend URL
	HTTP *http.Client // http.DefaultClient when nil
}

// Spend posts a spend and reads the answer; a network error, no answer
// within SpendTimeout, a 5xx or an answer that does not read is
// ErrIssuerDown.
func (c IssuerClient) Spend(ctx context.Context, tok []byte, share [16]byte, relay [32]byte) (gen uint64, may int64, err error) {
	out, err := c.post(ctx, SpendRequest{Pass: tok, Share: share[:], Relay: relay[:]})
	return out.Gen, out.May, err
}

// Renew posts a renewal (Spend's answers).
func (c IssuerClient) Renew(ctx context.Context, tok []byte, share [16]byte, relay [32]byte, gen uint64, peer [32]byte, carry int64) error {
	in := SpendRequest{Op: "renew", Pass: tok, Share: share[:], Relay: relay[:], Gen: gen, Bytes: carry}
	if peer != [32]byte{} {
		in.Peer = peer[:]
	}
	_, err := c.post(ctx, in)
	return err
}

// End posts a share's end (Spend's answers).
func (c IssuerClient) End(ctx context.Context, tok []byte, share [16]byte, relay [32]byte, gen uint64, carried int64, finished bool) error {
	_, err := c.post(ctx, SpendRequest{Op: "end", Pass: tok, Share: share[:], Relay: relay[:], Gen: gen, Bytes: carried, Finished: finished})
	return err
}

func (c IssuerClient) post(ctx context.Context, in SpendRequest) (spendAnswer, error) {
	ctx, cancel := context.WithTimeout(ctx, SpendTimeout)
	defer cancel()
	body, _ := json.Marshal(in) // #nosec G117 -- the pass goes to the issuer that spends it (its whole purpose), over https
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return spendAnswer{}, fmt.Errorf("%w (%v)", ErrIssuerDown, err)
	}
	req.Header.Set("Content-Type", "application/json")
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req) // #nosec G704 -- the operator's nf1.anon.plus_issuer
	if err != nil {
		return spendAnswer{}, fmt.Errorf("%w (%v)", ErrIssuerDown, err)
	}
	defer resp.Body.Close() //nolint:errcheck
	var out struct {
		Code string `json:"code"`
		spendAnswer
	}
	derr := json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&out)
	switch {
	case resp.StatusCode == http.StatusOK && derr == nil:
		return out.spendAnswer, nil
	case resp.StatusCode/100 == 5 || derr != nil:
		return spendAnswer{}, fmt.Errorf("%w (HTTP %d)", ErrIssuerDown, resp.StatusCode)
	}
	if e, ok := spendErrs[out.Code]; ok {
		return spendAnswer{}, e
	}
	return spendAnswer{}, fmt.Errorf("%w (HTTP %d, %q)", ErrIssuerDown, resp.StatusCode, out.Code)
}

// spendErrs are the issuer's refusals by their code in ServeSpend's answer.
var spendErrs = map[string]error{"forged": ErrForged, "expired": ErrExpired, "spent": ErrSpent, "full": ErrFull, "held": ErrHeld, "lost": ErrLost}
