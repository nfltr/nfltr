// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pluspass

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Purchase is what the store says of a purchase token.
type Purchase struct {
	ID string // the store's id of it, the same at each renewal: the issuer's budget key
	// Older are the ids of the purchases it replaced (Play: a switch
	// between monthly and yearly is a new purchase): one budget with it.
	Older   []string
	Product string
	Active  bool      // a subscription in its paid period, or a one-off purchase paid and not refunded
	Time    time.Time // when it was bought (Play: the purchase time its Developer API reports): the one-off window's start
	// Ends is when its paid period ends (a subscription: the store's
	// expiry; a one-off: zero, the end of its OneOffWindow) or, when not
	// Active, when it ended (expired or refunded): the ledger keeps the
	// purchase's order id and count until Retention after it.
	Ends time.Time
}

// Store is the issuer's port to one store's purchases (Google Play's
// purchases API now, the App Store's next; a fake in tests).
//
// An error that is ErrNotActive is the store's own no, with its reason (a
// test purchase); any other is a store that did not answer. Its text
// reaches the client and the log: never the token's.
type Store interface {
	Purchase(ctx context.Context, product, token string) (Purchase, error)
}

// Ledger counts the passes issued per budget key (spec/PlusPass.tla
// Issue) of a purchase ("<store>|<order id>") and deletes the purchase's
// order id and counts Retention after its end (FileLedger).
type Ledger interface {
	// Granted is how many passes batch (the digest of a request's key and
	// blinded messages) was granted before.
	Granted(purchase string, batch [32]byte) int
	// Given is how many passes the purchase and older, the purchases it
	// replaced, were given under the budget key sub. It changes nothing.
	// One another took the place of is ErrNotActive.
	Given(purchase string, older []string, sub string) (int, error)
	// Take grants batch at most n more of max under the purchase's budget
	// key sub, its paid period ending at end, and returns how many; a
	// batch granted before is its grant again, counted once. What older,
	// the purchases it replaced, took under sub counts too, and they take
	// no more.
	Take(purchase string, older []string, sub string, batch [32]byte, n, max int, end time.Time) (int, error)
	// End records that a purchase the ledger holds ended at end (expired
	// or refunded); a purchase it does not hold stays unrecorded.
	End(purchase string, end time.Time) error
}

// Retention is how long after a purchase ends or is refunded the ledger
// keeps its order id and pass count (for privacy;
// the Ferryit privacy page says it).
const Retention = 180 * 24 * time.Hour

// MaxBatch is the most passes one issue request asks for.
const MaxBatch = 32

// OneOffWindow is how long after its purchase a one-off pack's passes
// are issued (one phone move); a pass lives on to its key's expiry
// (the one-off key's epoch bounds it).
const OneOffWindow = 7 * 24 * time.Hour

// The issuer's refusals; each names the next step.
var (
	ErrNotActive = errors.New("this purchase is not active (expired, refunded or not paid); buy Plus again in the app")
	ErrBudget    = errors.New("this purchase's passes are all issued (Plus: 1 TB a month, 20 passes of 50 GB); Plus gets new passes next month")
	ErrProduct   = errors.New("this product is not a Plus product; update the app")
	// ErrKey: nothing was counted.
	ErrKey          = errors.New("the issuer does not sign with the key this request names; try again in a minute (the app reads the relay list again), or update the app")
	ErrStore        = errors.New("the store did not answer; try again in a minute")
	ErrUnknownStore = errors.New("this issuer does not serve purchases from this store; update the app")
	ErrOneOffWindow = errors.New("this one-off pack's 7 days are over (a pack is one phone move within 7 days of buying it); buy a new pack or Plus in the app")
	// ErrNoReissue: IssueRequest.Reissue is reserved in the frozen wire;
	// this issuer serves none (a pass names no relay: any listed relay
	// takes it, so none needs reissuing).
	ErrNoReissue = errors.New("this issuer reissues no passes (a pass is taken at any listed relay); share with the pass as it is")
)

// Issuer blind-signs passes for verified purchases (RFC 9578 section 6.2:
// the issuer sees the blinded message only).
type Issuer struct {
	stores   map[string]Store
	ledger   Ledger
	products map[string]map[string]string // store -> its product id -> tier
	budget   map[string]int               // tier -> passes per purchase (Plus: a calendar month; one-off: in all)

	mu     sync.Mutex
	keys   map[[32]byte]SignKey // the keys Issue signs with, by id
	older  []Key                // UseSpent's
	verify map[[32]byte]vkey    // every key whose passes Spend takes
	spent  *Spent               // the one spent set (UseSpent); nil: Spend refuses
	Now    func() time.Time     // time.Now when nil
}

// NewIssuer signs with keys, each while it has not expired and the request
// names it; stores are the stores
// served by name ("play"; "appstore" next); products maps each store's
// product ids to tiers (the operator's config); budget is passes per
// purchase and tier (a calendar month for "plus").
func NewIssuer(stores map[string]Store, products map[string]map[string]string, ledger Ledger, budget map[string]int, keys ...SignKey) *Issuer {
	is := &Issuer{stores: stores, ledger: ledger, products: products, keys: byID(keys), budget: budget}
	return is
}

func byID(keys []SignKey) map[[32]byte]SignKey {
	m := map[[32]byte]SignKey{}
	for _, k := range keys {
		m[k.ID()] = k
	}
	return m
}

// SetKeys makes keys the signing keys (a new month's beside the last
// one's). With a spent set in use, passes of the keys left out are
// refused from now on and their records are deleted.
func (is *Issuer) SetKeys(keys []SignKey) error {
	is.mu.Lock()
	defer is.mu.Unlock()
	old := is.keys
	is.keys = byID(keys)
	if is.spent == nil {
		return nil
	}
	if err := is.useSpent(is.spent); err != nil {
		is.keys = old
		return err
	}
	return nil
}

// UseSpent makes sp the issuer's one spent set (spec/PlusPass.tla Serve):
// Spend takes passes of the signing keys and of older, still published
// keys (the last epoch's), and forgets the sets of keys no longer given or
// expired.
func (is *Issuer) UseSpent(sp *Spent, older ...Key) error {
	is.mu.Lock()
	defer is.mu.Unlock()
	is.older = older
	return is.useSpent(sp)
}

func (is *Issuer) useSpent(sp *Spent) error {
	all := append([]Key(nil), is.older...)
	for _, k := range is.keys {
		all = append(all, k.Key)
	}
	m, err := verifiers(all)
	if err != nil {
		return err
	}
	if err := sp.keep(m, is.now()); err != nil {
		return err
	}
	is.verify, is.spent = m, sp
	return nil
}

func (is *Issuer) now() time.Time {
	if is.Now != nil {
		return is.Now()
	}
	return time.Now()
}

// errMalformed is a request no retry makes good; nothing was counted.
var errMalformed = errors.New("the pass request is malformed; update the app")

var errNoSpent = errors.New("pluspass: this issuer keeps no spent set (UseSpent)")

// Spend spends a pass for share by the relay whose secret is relay
// (spec/PlusPass.tla Serve) and returns the record's tenure and the bytes
// the relay may carry in it, Reserve of them booked: its signature
// under a published key, the key's expiry, then its record:
// a retry of the share takes the same pass (a retry never burns a
// second one), another relay under the holder's live lease ErrHeld (the
// pass kept), another share's record, an ended one, or one under which
// relays carried its Bound ErrSpent. The issuer
// learns the pass (unlinkable to its purchase), the time, and the relay
// that calls (the sha256 of its secret).
func (is *Issuer) Spend(_ context.Context, tok []byte, share [16]byte, relay [32]byte) (gen uint64, may int64, err error) {
	err = is.with(tok, func(p Parsed, k Key, now time.Time) (err error) {
		gen, may, err = is.spent.spend(p.KeyID, p.Nonce, share, sha256.Sum256(relay[:]), k.Bound(), now)
		return err
	})
	return gen, may, err
}

// Renew renews the lease of the relay whose secret is relay on share's
// record of tenure gen (spec/PlusPass.tla Renew); the holder names peer
// (the sha256 of its secret: Verifier.ID; zero: none) as its one peer, and
// books carry bytes for this tenure before it carries them.
// Refused (ErrLost, or the pass's key expired): the relay stops carrying.
func (is *Issuer) Renew(_ context.Context, tok []byte, share [16]byte, relay [32]byte, gen uint64, peer [32]byte, carry int64) error {
	return is.with(tok, func(p Parsed, k Key, now time.Time) error {
		return is.spent.renew(p.KeyID, p.Nonce, share, sha256.Sum256(relay[:]), gen, peer, carry, k.Bound(), now)
	})
}

// End is the end of share at the relay whose secret is relay
// (spec/PlusPass.tla ServeEnd), which carried carried bytes of it: finished
// (the pass's holder said so) is spent for good, else it is released: the
// share's next try, at any relay, takes the same pass.
func (is *Issuer) End(_ context.Context, tok []byte, share [16]byte, relay [32]byte, gen uint64, carried int64, finished bool) error {
	return is.with(tok, func(p Parsed, _ Key, _ time.Time) error {
		return is.spent.end(p.KeyID, p.Nonce, share, sha256.Sum256(relay[:]), gen, carried, finished)
	})
}

// Tally is how many passes were first spent after since, and how many of
// them reached their Bound with no word that a transfer finished: two
// numbers for the operator (many of the second: clients that never say it).
// Passes of keys that expired since are in neither.
func (is *Issuer) Tally(since time.Time) (spent, bound int) {
	is.mu.Lock()
	defer is.mu.Unlock()
	if is.spent == nil {
		return 0, 0
	}
	return is.spent.tally(is.verify, since, is.now())
}

// with runs f on a pass that checks (its signature under a published,
// unexpired key whose records were not forgotten), under the issuer's lock.
func (is *Issuer) with(tok []byte, f func(Parsed, Key, time.Time) error) error {
	is.mu.Lock()
	defer is.mu.Unlock()
	if is.spent == nil {
		return errNoSpent
	}
	now := is.now()
	for id, k := range is.verify { // an expired key's records go (bounded memory)
		if !now.Before(k.Expires) {
			if err := is.spent.forget(id, k.Expires); err != nil {
				return err
			}
		}
	}
	p, k, err := check(is.verify, tok, now)
	if err != nil {
		return err
	}
	if wm := is.spent.watermark(); !k.Expires.After(wm) { // its records were forgotten: fail closed
		slog.Warn("pluspass: refusing a pass of a key pruned at a watermark ahead of the issuer's clock (the clock stepped back); the app's next passes come from the next key",
			"watermark", wm, "clock", now, "key_expires", k.Expires)
		return ErrExpired
	}
	return f(p, k.Key, now)
}

// SpendRequest is POST spend's body (a relay's IssuerClient).
type SpendRequest struct {
	Op       string `json:"op,omitempty"` // "" (spend), "renew" or "end"
	Pass     []byte `json:"pass"`
	Share    []byte `json:"share"` // 16 bytes: the client's share id, the same on every retry
	Relay    []byte `json:"relay"` // 32 bytes: the relay process's secret (its id is the sha256)
	Gen      uint64 `json:"gen,omitempty"`
	Peer     []byte `json:"peer,omitempty"`     // renew: 32 bytes, the peer the holder names
	Bytes    int64  `json:"bytes,omitempty"`    // renew: booked for this tenure; end: carried in it
	Finished bool   `json:"finished,omitempty"` // end: the pass's holder said the transfer finished
}

// spendAnswer is the 200's body: the record's tenure and, of a spend, the
// bytes the relay may carry in it.
type spendAnswer struct {
	Gen uint64 `json:"gen"`
	May int64  `json:"may,omitempty"`
}

// ServeSpend is POST spend: SpendRequest -> 200 {"gen", "may"} or {"code",
// "error"} (code: forged, expired, spent, full, held, lost; a 5xx: the
// relay refuses the open with ErrIssuerDown).
func (is *Issuer) ServeSpend(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	var in SpendRequest
	if r.Method != http.MethodPost || json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&in) != nil || len(in.Share) != 16 || len(in.Relay) != 32 ||
		len(in.Peer) != 0 && len(in.Peer) != 32 || in.Op != "" && in.Op != "renew" && in.Op != "end" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"code": "request", "error": "the issuer takes POST {op, pass, share, relay[, gen, peer, bytes, finished]}; update the relay"})
		return
	}
	var share [16]byte
	var relay, peer [32]byte
	copy(share[:], in.Share)
	copy(relay[:], in.Relay)
	copy(peer[:], in.Peer)
	out := spendAnswer{Gen: in.Gen}
	var err error
	switch in.Op {
	case "":
		out.Gen, out.May, err = is.Spend(r.Context(), in.Pass, share, relay)
	case "renew":
		err = is.Renew(r.Context(), in.Pass, share, relay, in.Gen, peer, in.Bytes)
	default:
		err = is.End(r.Context(), in.Pass, share, relay, in.Gen, in.Bytes, in.Finished)
	}
	if err == nil {
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	for code, e := range spendErrs {
		if errors.Is(err, e) {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "error": e.Error()})
			return
		}
	}
	slog.Error("pluspass: the spend failed; the relay refuses the open (the pass is kept)", "err", err)
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": "down", "error": ErrIssuerDown.Error()})
}

// Issue verifies the purchase with its store, blind-signs blinded with the
// key named kid and takes len(blinded) passes (or what is left) from the
// purchase's budget before it answers. The same request again is the same
// answer, counted once (spec/PlusLedger.tla Issue): blind RSA is
// deterministic. The purchase token is never logged or kept.
func (is *Issuer) Issue(ctx context.Context, store, product, token string, kid [32]byte, blinded [][]byte) (Key, [][]byte, error) {
	out, err := is.issue(ctx, store, product, token, kid, blinded)
	return out.Key, out.Sigs, err
}

// tierOf is the port and the tier of a store's product.
func (is *Issuer) tierOf(store, product string) (Store, string, error) {
	st, ok := is.stores[store]
	if !ok {
		names := make([]string, 0, len(is.stores))
		for n := range is.stores {
			names = append(names, n)
		}
		sort.Strings(names)
		return nil, "", fmt.Errorf("%w (%q; it serves %s)", ErrUnknownStore, store, strings.Join(names, ", "))
	}
	tier, ok := is.products[store][product]
	if !ok {
		return nil, "", ErrProduct
	}
	return st, tier, nil
}

// purchase asks the store for token's purchase of product: active, with the
// ledger's names of it and of those it replaced. One that ended is
// ErrNotActive, its end recorded.
func (is *Issuer) purchase(ctx context.Context, st Store, store, product, token string) (p Purchase, id string, older []string, err error) {
	p, err = st.Purchase(ctx, product, token)
	if errors.Is(err, ErrNotActive) {
		return p, "", nil, err
	}
	if err != nil {
		return p, "", nil, fmt.Errorf("%w (%v)", ErrStore, err)
	}
	id = store + "|" + p.ID
	if !p.Active || p.Product != product || p.ID == "" {
		if p.Product == product && p.ID != "" && !p.Ends.IsZero() { // expired or refunded: its retention runs from its end
			if err := is.ledger.End(id, p.Ends); err != nil {
				return p, "", nil, err
			}
		}
		return p, "", nil, ErrNotActive
	}
	for _, o := range p.Older {
		older = append(older, store+"|"+o)
	}
	return p, id, older, nil
}

// budgetKey is what a purchase of tier is counted under at now: Plus by the
// calendar month (UTC).
func budgetKey(tier string, now time.Time) string {
	if tier == "plus" {
		return tier + "|" + now.UTC().Format("2006-01")
	}
	return tier
}

// Count is how many passes the issuer gave for a purchase of its budget
// (Plus: this calendar month's), for the buyer's own screen. What became of
// them the issuer does not know: it cannot tell a spent pass's purchase.
type Count struct {
	Given int   `json:"given"`
	Of    int   `json:"of"`
	At    int64 `json:"at"` // Unix seconds by the issuer's clock: the month is its
	// Unanswered is how many passes the batch the question names was given
	// (also when in another month): an answer that was lost, which the same
	// request brings again.
	Unanswered int `json:"unanswered,omitempty"`
}

// Count answers how many passes the purchase was given, and gives none. A
// batch the client holds no answer to is named by its kid and blinded (none:
// nil).
func (is *Issuer) Count(ctx context.Context, store, product, token string, kid [32]byte, blinded [][]byte) (Count, error) {
	st, tier, err := is.tierOf(store, product)
	if err != nil {
		return Count{}, err
	}
	_, purchase, older, err := is.purchase(ctx, st, store, product, token)
	if err != nil {
		return Count{}, err
	}
	now := is.now()
	n, err := is.ledger.Given(purchase, older, budgetKey(tier, now))
	if err != nil {
		return Count{}, err
	}
	return Count{Given: n, Of: is.budget[tier], At: now.Unix(), Unanswered: is.ledger.Granted(purchase, batchOf(kid, blinded))}, nil
}

func (is *Issuer) issue(ctx context.Context, store, product, token string, kid [32]byte, blinded [][]byte) (IssueResponse, error) {
	var none IssueResponse
	st, tier, err := is.tierOf(store, product)
	if err != nil {
		return none, err
	}
	is.mu.Lock()
	k, ok := is.keys[kid]
	is.mu.Unlock()
	now := is.now()
	if !ok || k.Tier != tier || !now.Before(k.Expires) {
		return none, ErrKey
	}
	if len(blinded) == 0 || len(blinded) > MaxBatch {
		return none, fmt.Errorf("%w: ask for 1 to %d passes at a time", errMalformed, MaxBatch)
	}
	p, purchase, older, err := is.purchase(ctx, st, store, product, token)
	if err != nil {
		return none, err
	}
	batch := batchOf(kid, blinded)
	if is.ledger.Granted(purchase, batch) == 0 {
		if !k.signsAt(now) {
			return none, ErrKey
		}
		if tier == "oneoff" && time.Since(p.Time) > OneOffWindow {
			return none, ErrOneOffWindow
		}
	}
	end := p.Ends
	if end.IsZero() && tier == "oneoff" {
		end = p.Time.Add(OneOffWindow)
	}
	if end.IsZero() {
		return none, fmt.Errorf("pluspass: the %s store's port gave no end for an active %s purchase, so its record could not be deleted on time; fix the port (Purchase.Ends)", store, tier)
	}
	sub := budgetKey(tier, now)
	// Signed before it is counted: a malformed message costs no pass.
	s := blindSigner(k)
	sigs := make([][]byte, len(blinded))
	for i, m := range blinded {
		if sigs[i], err = s.BlindSign(m); err != nil {
			return none, fmt.Errorf("%w: %v", errMalformed, err)
		}
	}
	n, err := is.ledger.Take(purchase, older, sub, batch, len(blinded), is.budget[tier], end)
	if err != nil {
		return none, err
	}
	if n == 0 {
		return none, ErrBudget
	}
	out := IssueResponse{Key: k.Key, Sigs: sigs[:n]}
	if given, err := is.ledger.Given(purchase, older, sub); err == nil { // else replaced meanwhile: these passes are its last
		out.Count = &Count{Given: given, Of: is.budget[tier], At: now.Unix()}
	}
	return out, nil
}

// batchOf is a request's digest: its key and its blinded messages, which
// say nothing of the passes (blindness).
func batchOf(kid [32]byte, blinded [][]byte) [32]byte {
	h := sha256.New()
	h.Write(kid[:])
	for _, b := range blinded {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(b)))) // #nosec G115 -- at most the request's 64 KiB
		h.Write(b)
	}
	return [32]byte(h.Sum(nil))
}

// IssueRequest is POST issue's body.
type IssueRequest struct {
	Store         string   `json:"store"` // "play" ("appstore" next)
	Product       string   `json:"product"`
	PurchaseToken string   `json:"purchase_token"`
	Key           []byte   `json:"key"` // the id of the published key the messages are blinded under
	Blinded       [][]byte `json:"blinded"`
	// Reissue is reserved in the frozen wire (it was: unspent passes of a
	// gone home relay; a pass names no relay now). Not served:
	// ErrNoReissue (501), nothing signed or counted.
	Reissue [][]byte `json:"reissue,omitempty"`
	// Count asks how many passes the purchase was given and takes none: the
	// answer is {"count": Count}. Key and Blinded then name a batch whose
	// answer was lost, or are left out.
	Count bool `json:"count,omitempty"`
}

// IssueResponse is its answer: the key signed with and the blind
// signatures (fewer than asked when the budget had fewer left).
type IssueResponse struct {
	Key  Key      `json:"key"`
	Sigs [][]byte `json:"sigs"`
	// Count is the purchase's count with these passes in it.
	Count *Count `json:"count,omitempty"`
}

// ServeHTTP is POST issue: IssueRequest -> IssueResponse (with Count set: its
// "count" alone), or {"error"}.
func (is *Issuer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	var in IssueRequest
	if r.Method != http.MethodPost || json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in) != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "the issuer takes POST {store, product, purchase_token, key, blinded}; update the app"})
		return
	}
	if len(in.Reissue) > 0 {
		w.WriteHeader(http.StatusNotImplemented)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": ErrNoReissue.Error()})
		return
	}
	if len(in.Key) != 32 && (!in.Count || len(in.Key) != 0) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "this request names no pass key; update the app"})
		return
	}
	var kid [32]byte
	copy(kid[:], in.Key)
	var out any
	var err error
	if in.Count {
		var c Count
		c, err = is.Count(r.Context(), in.Store, in.Product, in.PurchaseToken, kid, in.Blinded)
		out = map[string]Count{"count": c}
	} else {
		out, err = is.issue(r.Context(), in.Store, in.Product, in.PurchaseToken, kid, in.Blinded)
	}
	if err != nil {
		// Not a refusal (the ledger did not write): the request may be
		// counted, so the client keeps it and sends it again.
		st, text := http.StatusServiceUnavailable, "the issuer could not record this request; try again in a minute"
		switch {
		case errors.Is(err, errMalformed), errors.Is(err, ErrProduct), errors.Is(err, ErrUnknownStore):
			st = http.StatusBadRequest
		case errors.Is(err, ErrNotActive), errors.Is(err, ErrOneOffWindow):
			st = http.StatusPaymentRequired
		case errors.Is(err, ErrKey):
			st = http.StatusConflict
		case errors.Is(err, ErrBudget):
			st = http.StatusTooManyRequests
		case errors.Is(err, ErrStore):
			st = http.StatusBadGateway
		}
		if st == http.StatusServiceUnavailable {
			slog.Error("pluspass: the request was not answered", "err", err)
		} else {
			text = err.Error()
		}
		w.WriteHeader(st)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": text})
		return
	}
	_ = json.NewEncoder(w).Encode(out)
}
