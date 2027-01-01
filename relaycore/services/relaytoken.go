// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package services

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/textproto"
	"slices"
	"strings"
	"sync"
	"time"
)

// Who may assert which header to a service agent: the relay alone, every
// header. A service's API runs apart from the relay, behind an agent's tcp
// service, so its socket proves nothing about who speaks on it. A service
// therefore answers a request only when it carries, in RelayTokenHeader, a
// token the relay signed for that very request with its identity key
// (anon.share.identity_key): the service's name, the method, the request
// target, every X- header (all the relay's assertions are X- headers) and
// the body's hash, good once and for RelayTokenLife. The relay forwards no
// body it cannot bind so. Being a machine of the service's own account
// grants nothing.
//
// The token is a JWS compact serialization signed with EdDSA (RFC 7515,
// RFC 8037) whose claims follow DPoP's proof (RFC 9449: jti, htm, htu) with the
// header and body digests added.

// RelayTokenHeader carries the relay's token for one request to a service.
const RelayTokenHeader = "X-Nfltr-Relay-Token" // #nosec G101 -- a header's name, not a credential

// RelayTokenLife is how long a token is good for, and how far a service's
// clock may be behind the relay's.
const RelayTokenLife = time.Minute

// CallerBody is the largest body of a caller's request the relay holds to
// bind it, unless its route says otherwise (SignRelayRequests).
const CallerBody = 64 << 10

// MaxSignedBody is the largest body any token binds: the relay's own
// reports, already in its memory, and the most a service reads to check
// one.
const MaxSignedBody = 4 << 20

// maxUsedTokens is how many tokens a service remembers as used (TrustRelay):
// over 4000 requests a second for a token's life, about 25 MB when full.
const maxUsedTokens = 1 << 18

// ErrBodyTooLarge and ErrBodyNoLength are why the relay does not forward a
// request to a service: it cannot bind the body to its signature.
var (
	ErrBodyTooLarge = errors.New("request body too large")
	ErrBodyNoLength = errors.New("request body of unknown length: send it with a Content-Length")
)

const relayTokenHead = `{"alg":"EdDSA","typ":"JWT"}` // #nosec G101 -- the token's public JOSE header, not a credential

type relayTokenClaims struct {
	ID      string `json:"jti"` // this token, no other
	Aud     string `json:"aud"` // the service
	Iat     int64  `json:"iat"`
	Exp     int64  `json:"exp"`
	Method  string `json:"htm"`
	Target  string `json:"htu"` // path and query
	Headers string `json:"hh"`  // digest of the X- headers
	Body    string `json:"bh"`  // digest of the body
}

// ErrRelayToken is why RelayOnly refuses a request.
var ErrRelayToken = errors.New("no valid relay token: this API answers the relay only (the relay signs each request with its identity key; set the service's NFLTR_RELAY_PIN to the pin `nfltr-relay identity --key FILE` prints)")

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// headerDigest is the digest of h's X- headers but the token's own, as a
// server reads them: names in canonical form, values trimmed.
func headerDigest(h http.Header) string {
	x := map[string][]string{}
	for name, values := range h {
		if name = textproto.CanonicalMIMEHeaderKey(name); strings.HasPrefix(name, "X-") && name != RelayTokenHeader {
			x[name] = append(x[name], values...)
		}
	}
	d := sha256.New()
	for _, name := range slices.Sorted(maps.Keys(x)) {
		_, _ = fmt.Fprintf(d, "%d:%s=%d\n", len(name), name, len(x[name]))
		for _, v := range x[name] {
			v = textproto.TrimString(v)
			_, _ = fmt.Fprintf(d, "%d:%s\n", len(v), v)
		}
	}
	return b64(d.Sum(nil))
}

// bodyDigest is the body claim for r, whose body it reads and puts back;
// one over limit bytes or of unknown length has none (net/http: a body
// with length 0 is one of unknown length).
func bodyDigest(r *http.Request, limit int64) (string, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return b64(sha256.New().Sum(nil)), nil
	}
	if r.ContentLength > limit {
		return "", fmt.Errorf("%w: %d bytes, at most %d here", ErrBodyTooLarge, r.ContentLength, limit)
	}
	if r.ContentLength <= 0 {
		return "", ErrBodyNoLength
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, r.ContentLength))
	if err != nil {
		return "", err
	}
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(b), r.Body), r.Body}
	sum := sha256.Sum256(b)
	return b64(sum[:]), nil
}

type relaySigner struct {
	key     func() ed25519.PrivateKey
	service string
	bodies  func(*http.Request) int64
	next    http.RoundTripper
}

// SignRelayRequests is next, with every request signed for service by the
// relay's identity key (RelayTokenHeader). While key answers nil (a relay
// started without one) requests go unsigned: a service refuses them.
//
// A request whose body it cannot bind is not sent: ErrBodyNoLength, or
// ErrBodyTooLarge over what bodies answers for it (nil: CallerBody). A
// body the relay made itself, in memory already (its GetBody is set), may
// be MaxSignedBody long.
func SignRelayRequests(key func() ed25519.PrivateKey, service string, bodies func(*http.Request) int64, next http.RoundTripper) http.RoundTripper {
	if bodies == nil {
		bodies = func(*http.Request) int64 { return CallerBody }
	}
	return &relaySigner{key: key, service: service, bodies: bodies, next: next}
}

func (s *relaySigner) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context()) // a RoundTripper leaves its request alone
	r.Header.Del(RelayTokenHeader)
	key := s.key()
	if key == nil {
		return s.next.RoundTrip(r)
	}
	limit := s.bodies(r)
	if r.GetBody != nil {
		limit = MaxSignedBody
	}
	body, err := bodyDigest(r, limit)
	if err != nil {
		_ = r.Body.Close()
		return nil, err
	}
	now := time.Now()
	claims, err := json.Marshal(relayTokenClaims{
		ID: rand.Text(), Aud: s.service, Iat: now.Unix(), Exp: now.Add(RelayTokenLife).Unix(),
		Method: r.Method, Target: r.URL.RequestURI(), Headers: headerDigest(r.Header), Body: body,
	})
	if err != nil {
		return nil, err
	}
	in := b64([]byte(relayTokenHead)) + "." + b64(claims)
	r.Header.Set(RelayTokenHeader, in+"."+b64(ed25519.Sign(key, []byte(in))))
	return s.next.RoundTrip(r)
}

// CloseIdleConnections passes on to next (http.Client.CloseIdleConnections).
func (s *relaySigner) CloseIdleConnections() {
	if c, ok := s.next.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// verifyRelayToken checks r's token against trust for service and spends
// it in used; it reads the body and puts it back.
func verifyRelayToken(trust RelayTrust, used *usedTokens, service string, r *http.Request) error {
	token := r.Header.Get(RelayTokenHeader)
	in, sigB64, ok := strings.CutLast(token, ".")
	if !ok || len(r.Header.Values(RelayTokenHeader)) != 1 {
		return ErrRelayToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || !slices.ContainsFunc(trust.Keys, func(k ed25519.PublicKey) bool {
		return len(k) == ed25519.PublicKeySize && ed25519.Verify(k, []byte(in), sig)
	}) {
		return ErrRelayToken
	}
	head, claimsB64, _ := strings.Cut(in, ".")
	raw, err := base64.RawURLEncoding.DecodeString(claimsB64)
	var c relayTokenClaims
	if err != nil || head != b64([]byte(relayTokenHead)) || json.Unmarshal(raw, &c) != nil {
		return ErrRelayToken
	}
	now := time.Now()
	if c.Aud != service || // another service's
		c.Method != r.Method ||
		c.Target != r.URL.RequestURI() ||
		c.Headers != headerDigest(r.Header) ||
		now.Before(time.Unix(c.Iat, 0).Add(-RelayTokenLife)) || c.Exp-c.Iat > int64(RelayTokenLife/time.Second) {
		return ErrRelayToken
	}
	if got, err := bodyDigest(r, trust.MaxBody); err != nil || got != c.Body {
		return ErrRelayToken
	}
	return used.use(c.ID, time.Unix(c.Exp, 0))
}

// RelayTrust is what a service run apart checks the relay's tokens with
// (TrustRelay).
type RelayTrust struct {
	Keys    []ed25519.PublicKey // the relay's identity keys (ParseRelayPins)
	MaxBody int64               // the largest body read to check its hash
	MaxUsed int                 // how many used tokens are remembered until they expire
}

// TrustRelay is the trust of a service in the relay of keys.
func TrustRelay(keys []ed25519.PublicKey) RelayTrust {
	return RelayTrust{Keys: keys, MaxBody: MaxSignedBody, MaxUsed: maxUsedTokens}
}

// Check refuses the start of a service whose trust lacks a key or one of
// the two rules a signed request rests on, naming each.
func (t RelayTrust) Check() error {
	if len(t.Keys) == 0 {
		return ErrNoRelayPin
	}
	var off []string
	if t.MaxBody <= 0 {
		off = append(off, "check each request's body against the relay's signature (RelayTrust.MaxBody)")
	}
	if t.MaxUsed <= 0 {
		off = append(off, "refuse a relay token used before (RelayTrust.MaxUsed)")
	}
	if len(off) > 0 {
		return fmt.Errorf("a service run apart does not start unless it can %s: configure it with services.TrustRelay", strings.Join(off, " and "))
	}
	return nil
}

// errTokensFull: every remembered token is still good, so forgetting one
// would let it be used again.
var errTokensFull = errors.New("too many requests at once: try again shortly")

// usedTokens are the tokens a service accepted, by ID, until they expire;
// at most max, and never one forgotten early.
type usedTokens struct {
	max   int
	mu    sync.Mutex
	exp   map[string]time.Time
	swept time.Time
}

// use spends token id, good until exp: once.
func (u *usedTokens) use(id string, exp time.Time) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := time.Now()
	if now.After(exp) { // now, its body read: past exp its first use may be forgotten
		return ErrRelayToken
	}
	if _, used := u.exp[id]; used || id == "" {
		return ErrRelayToken
	}
	if since := now.Sub(u.swept); since >= RelayTokenLife || len(u.exp) >= u.max && since >= time.Second {
		maps.DeleteFunc(u.exp, func(_ string, exp time.Time) bool { return now.After(exp) })
		u.swept = now
	}
	if len(u.exp) >= u.max {
		return errTokensFull
	}
	u.exp[id] = exp
	return nil
}

// RelayOnly is next behind the relay's token: a request without a token
// one of trust's keys signed for service and for this very request, or
// with one used before, is answered 403 and never reaches next, whatever
// headers it carries.
func RelayOnly(trust RelayTrust, service string, next http.Handler) http.Handler {
	used := &usedTokens{max: trust.MaxUsed, exp: map[string]time.Time{}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := verifyRelayToken(trust, used, service, r)
		if errors.Is(err, errTokensFull) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		r.Header.Del(RelayTokenHeader)
		next.ServeHTTP(w, r)
	})
}

// ErrNoRelayPin refuses the start of a service that was given no relay pin.
var ErrNoRelayPin = errors.New("no relay pin: set NFLTR_RELAY_PIN to what `nfltr-relay identity --key FILE` prints for the relay's anon.share.identity_key (the service answers only requests that relay signed)")

// ParseRelayPins reads the relay identity pins of v (comma separated, as
// `nfltr-relay identity` prints them; two during a key change).
func ParseRelayPins(v string) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for _, p := range strings.FieldsFunc(v, func(c rune) bool { return c == ',' || c == ' ' }) {
		k, err := base64.StdEncoding.DecodeString(p)
		if err != nil || len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("relay pin %q is not a relay identity pin: use what `nfltr-relay identity --key FILE` prints for the relay's anon.share.identity_key", p)
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, ErrNoRelayPin
	}
	return keys, nil
}
