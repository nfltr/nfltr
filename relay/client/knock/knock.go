// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package knock is the client of a relay's knock store: receive later
// without stored bytes. A sender parks a share (its rid and an anonymous
// push token, proved by the address's registration proof, with a Plus
// pass for a longer park) and may go offline; a receiver who finds it
// offline knocks under a fresh contact and waits; the sender, back,
// lists the pending contacts and answers each, which wakes only that
// receiver; revoke forgets the share. The relay keeps metadata only (the
// rid, a contact, an expiry), never file bytes or names.
//
// Wire: POST <relay>/k/v1/<op> with a JSON body, ops park, knock, wait,
// pending, answer, revoke. 200 is done; 202 is a wait the relay held as
// long as it holds one (ask again); a refusal carries a code (its error
// here) and the relay's sentence, which names the next step.
package knock

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/proto/wire/carriage"
)

// Path is the prefix a relay serves its knock store under.
const Path = "/k/v1/"

// RID is a share's id: its nf1 address's rendezvous id.
type RID = [16]byte

// Contact is a receiver's ephemeral contact: 16 random bytes it draws for
// one knock and waits on (a bearer secret: whoever holds it is woken).
type Contact = [16]byte

// Token is a share's push token: an opaque value of a typed kind. Type
// is "fcm" (an FCM registration token) or "apns" (an APNs device token);
// Value is the provider's token, 1 to 4096 bytes, opaque to the relay
// (sent base64). The zero Token is none.
type Token struct {
	Type  string
	Value []byte
}

// The relay's refusals, by code. The error a call returns is one of these
// (errors.Is) with the relay's own sentence as its text.
var (
	ErrProof      = errors.New("knock: the registration proof does not hold for this share at this relay")
	ErrNoShare    = errors.New("knock: no share is parked at this address on its relay")
	ErrGone       = errors.New("knock: the request is gone (expired, answered, or the share was revoked)")
	ErrBusy       = errors.New("knock: this share has its most pending requests")
	ErrFull       = errors.New("knock: the relay holds its most parked shares")
	ErrToken      = errors.New("knock: the push token is too long")
	ErrPass       = errors.New("knock: the relay refused the Plus pass")
	ErrSlow       = errors.New("knock: too many parks or knocks from this network")
	ErrSourceFull = errors.New("knock: this network keeps its most shares parked on this relay")
	ErrUpdate     = errors.New("knock: the relay cannot read the park's tokens (a critical token it does not know); park on another listed relay")
)

var codes = map[string]error{
	"proof": ErrProof, "no-share": ErrNoShare, "gone": ErrGone, "busy": ErrBusy, "full": ErrFull,
	"token": ErrToken, "pass": ErrPass, "slow": ErrSlow, "source-full": ErrSourceFull, "update": ErrUpdate,
}

// refusal is a refusal's error (err) with the relay's sentence.
type refusal struct {
	err error
	msg string
}

func (r refusal) Error() string {
	if r.msg == "" {
		return r.err.Error()
	}
	return r.msg
}
func (r refusal) Unwrap() error { return r.err }

type msg struct {
	RID     string    `json:"rid"`               // 32 lowercase hex digits
	Proof   string    `json:"proof,omitempty"`   // the registration proof, base64 raw URL
	Token   *tokenMsg `json:"token,omitempty"`   // park: the push token (none: absent)
	Tokens  string    `json:"tokens,omitempty"`  // park: a token set (carriage), base64 raw URL
	Contact string    `json:"contact,omitempty"` // 32 lowercase hex digits
}

// tokenMsg is a push token on the wire: {"type", "value" (base64 raw URL)}.
type tokenMsg struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type reply struct {
	Until    int64    `json:"until,omitempty"`    // knock: the request's expiry, Unix seconds
	Contacts []string `json:"contacts,omitempty"` // pending
	Error    string   `json:"error,omitempty"`
	Code     string   `json:"code,omitempty"`
}

// Client calls a relay's knock store.
type Client struct {
	Base string       // the relay's origin, e.g. https://relay.example
	HTTP *http.Client // nil: http.DefaultClient
}

func hexOf(b [16]byte) string { return hex.EncodeToString(b[:]) }

func (c *Client) call(ctx context.Context, op string, m msg) (int, reply, error) {
	b, _ := json.Marshal(m) // #nosec G117 -- the proof, push token and pass go to the relay that checks and keeps them (the call's whole purpose)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(c.Base, "/")+Path+op, bytes.NewReader(b))
	if err != nil {
		return 0, reply{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := relaytrust.Client(c.HTTP).Do(req)
	if err != nil {
		return 0, reply{}, err
	}
	defer res.Body.Close() //nolint:errcheck
	var rep reply
	derr := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&rep)
	if derr == nil && (res.StatusCode == http.StatusOK || res.StatusCode == http.StatusAccepted) {
		return res.StatusCode, rep, nil
	}
	if e, ok := codes[rep.Code]; ok && derr == nil {
		return res.StatusCode, rep, refusal{e, rep.Error}
	}
	return res.StatusCode, rep, fmt.Errorf("knock: %s: HTTP %d: no knock store answered at %s (an older relay, or not a relay)", op, res.StatusCode, c.Base)
}

func owner(rid RID, proof []byte) msg {
	return msg{RID: hexOf(rid), Proof: base64.RawURLEncoding.EncodeToString(proof)}
}

// Park parks rid's share with the push token (the zero Token: none) and
// a Plus pass (nil: a free park). Parking again renews it (never shortens
// it).
func (c *Client) Park(ctx context.Context, rid RID, proof []byte, token Token, pass []byte) error {
	m := owner(rid, proof)
	if token.Type != "" || token.Value != nil {
		m.Token = &tokenMsg{Type: token.Type, Value: base64.RawURLEncoding.EncodeToString(token.Value)}
	}
	if pass != nil {
		set, err := carriage.Encode([]carriage.Token{{Type: carriage.PlusPass, Bytes: pass}})
		if err != nil {
			return fmt.Errorf("knock: the Plus pass cannot be sent (%w); park without it", err)
		}
		m.Tokens = base64.RawURLEncoding.EncodeToString(set)
	}
	_, _, err := c.call(ctx, "park", m)
	return err
}

// Knock leaves a pending request at rid's share under a fresh contact and
// returns it with the request's expiry.
func (c *Client) Knock(ctx context.Context, rid RID) (Contact, time.Time, error) {
	var ct Contact
	_, _ = rand.Read(ct[:])
	_, rep, err := c.call(ctx, "knock", msg{RID: hexOf(rid), Contact: hexOf(ct)})
	return ct, time.Unix(rep.Until, 0), err
}

// Wait blocks until the sender answers ct's request (nil), the request is
// gone (ErrGone), or ctx ends. c.HTTP's timeout must exceed the relay's
// hold of one wait (50 s).
func (c *Client) Wait(ctx context.Context, rid RID, ct Contact) error {
	for {
		code, _, err := c.call(ctx, "wait", msg{RID: hexOf(rid), Contact: hexOf(ct)})
		if err != nil || code == http.StatusOK {
			return err
		}
	}
}

// Pending lists the contacts with a live request at rid's share.
func (c *Client) Pending(ctx context.Context, rid RID, proof []byte) ([]Contact, error) {
	_, rep, err := c.call(ctx, "pending", owner(rid, proof))
	var cs []Contact
	for _, s := range rep.Contacts {
		if d, derr := hex.DecodeString(s); derr == nil && len(d) == 16 {
			cs = append(cs, Contact(d))
		}
	}
	return cs, err
}

// Answer wakes the receiver waiting on ct.
func (c *Client) Answer(ctx context.Context, rid RID, proof []byte, ct Contact) error {
	m := owner(rid, proof)
	m.Contact = hexOf(ct)
	_, _, err := c.call(ctx, "answer", m)
	return err
}

// Revoke forgets rid's share and its requests (revoking a share not
// parked is no error).
func (c *Client) Revoke(ctx context.Context, rid RID, proof []byte) error {
	_, _, err := c.call(ctx, "revoke", owner(rid, proof))
	return err
}
