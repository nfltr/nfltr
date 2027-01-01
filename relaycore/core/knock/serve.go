// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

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
	"net/netip"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/proto/wire/carriage"
)

// Path is the prefix the relay serves the store under (POST, JSON):
// park, knock, wait, pending, answer, revoke.
const Path = "/k/v1/"

// Hold is the longest a wait request is held before the relay answers
// 202 (still waiting: wait again), under common proxies' idle limits.
var Hold = 50 * time.Second

// maxBody bounds a request: a park's full token set (carriage.MaxSet,
// 21846 bytes as base64 raw URL) and its other fields fit.
const maxBody = 32 << 10

type msg struct {
	RID     string    `json:"rid"`               // 32 hex digits
	Proof   string    `json:"proof,omitempty"`   // the registration proof, base64 raw URL
	Token   *tokenMsg `json:"token,omitempty"`   // park: the push token (none: absent)
	Tokens  string    `json:"tokens,omitempty"`  // park: a token set (carriage), base64 raw URL; its PlusPass a Plus pass (none: a free park)
	Contact string    `json:"contact,omitempty"` // 32 hex digits
}

// tokenMsg is a push token on the wire: {"type": "fcm"|"apns", "value":
// base64 raw URL of 1 to Settings.Token bytes}.
type tokenMsg struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type reply struct {
	Until    int64    `json:"until,omitempty"`    // knock: the request's expiry, Unix seconds
	Contacts []string `json:"contacts,omitempty"` // pending
	Error    string   `json:"error,omitempty"`
	Code     string   `json:"code,omitempty"` // the refusal's name: its error at the client (two share a status)
}

// statusOf maps the store's errors to HTTP statuses (and back: errOf).
var statuses = []struct {
	err  error
	code int
	name string
}{
	{ErrProof, http.StatusForbidden, "proof"},
	{ErrNoShare, http.StatusNotFound, "no-share"},
	{ErrGone, http.StatusGone, "gone"},
	{ErrBusy, http.StatusTooManyRequests, "busy"},
	{ErrFull, http.StatusServiceUnavailable, "full"},
	{ErrToken, http.StatusRequestEntityTooLarge, "token"},
	{ErrPass, http.StatusPaymentRequired, "pass"},
	{ErrSlow, http.StatusTooManyRequests, "slow"},
	{ErrSourceFull, http.StatusTooManyRequests, "source-full"},
	{ErrUpdate, http.StatusBadRequest, "update"},
}

// source is r's source: st.Source's, else its remote address.
func (st *Store) source(r *http.Request) netip.Addr {
	if st.Source != nil {
		return st.Source(r)
	}
	ap, _ := netip.ParseAddrPort(r.RemoteAddr)
	return ap.Addr()
}

func decode16(s string) (b [16]byte, ok bool) {
	d, err := hex.DecodeString(s)
	if err != nil || len(d) != 16 || s != strings.ToLower(s) {
		return b, false
	}
	return [16]byte(d), true
}

// ServeHTTP serves Path.
func (st *Store) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	op, ok := strings.CutPrefix(r.URL.Path, Path)
	if !ok || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	var m msg
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	derr := dec.Decode(&m)
	if derr == nil && dec.Decode(&struct{}{}) != io.EOF { // one object, nothing after it
		derr = errors.New("bytes after the request object")
	}
	if derr != nil {
		write(w, http.StatusBadRequest, reply{Error: "knock: malformed request: " + derr.Error()})
		return
	}
	rid, ok := decode16(m.RID)
	if !ok {
		write(w, http.StatusBadRequest, reply{Error: "knock: rid: want 32 lowercase hex digits"})
		return
	}
	proof, perr := base64.RawURLEncoding.DecodeString(m.Proof)
	if perr != nil {
		proof = nil // not the bytes before the bad digit: no proof (ErrProof)
	}
	contact, okC := decode16(m.Contact)
	needC := op == "knock" || op == "wait" || op == "answer"
	if needC && !okC {
		write(w, http.StatusBadRequest, reply{Error: "knock: contact: want 32 lowercase hex digits"})
		return
	}
	var rep reply
	var err error
	if op == "pending" || op == "answer" || op == "revoke" {
		if err := st.allowProof(st.source(r)); err != nil { // before the proof's check, as a park's
			refuse(w, err)
			return
		}
	}
	switch op {
	case "park":
		raw, derr := base64.RawURLEncoding.DecodeString(m.Tokens)
		if derr != nil {
			err = fmt.Errorf("%w (the park's tokens: %w)", ErrUpdate, derr)
			break
		}
		ts, terr := carriage.Decode(raw, carriage.PlusPass)
		if terr != nil {
			err = fmt.Errorf("%w (the park's tokens: %w)", ErrUpdate, terr)
			break
		}
		pass := carriage.Find(ts, carriage.PlusPass)
		var tok Token
		if m.Token != nil {
			v, derr := base64.RawURLEncoding.DecodeString(m.Token.Value)
			if derr != nil {
				err = ErrToken
				break
			}
			tok = Token{Type: m.Token.Type, Value: v}
		}
		err = st.Park(r.Context(), st.source(r), rid, proof, tok, pass)
	case "knock":
		var until time.Time
		if until, err = st.Knock(r.Context(), st.source(r), rid, contact); err == nil {
			rep.Until = until.Unix()
		}
	case "wait":
		var release func()
		if release, err = st.holdWait(st.source(r), rid, contact); err != nil {
			break
		}
		defer release()
		ctx, cancel := context.WithTimeout(r.Context(), Hold)
		defer cancel()
		if err = st.Wait(ctx, rid, contact); errors.Is(err, context.DeadlineExceeded) && r.Context().Err() == nil {
			write(w, http.StatusAccepted, reply{})
			return
		}
	case "pending":
		var cs []Contact
		cs, err = st.Pending(rid, proof)
		for _, c := range cs {
			rep.Contacts = append(rep.Contacts, hex.EncodeToString(c[:]))
		}
	case "answer":
		err = st.Answer(rid, proof, contact)
	case "revoke":
		err = st.Revoke(rid, proof)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		refuse(w, err)
		return
	}
	write(w, http.StatusOK, rep)
}

// refuse answers err with its status and code (statuses).
func refuse(w http.ResponseWriter, err error) {
	code, rep := http.StatusInternalServerError, reply{Error: err.Error()}
	for _, s := range statuses {
		if errors.Is(err, s.err) {
			code, rep.Code = s.code, s.name
		}
	}
	write(w, code, rep)
}

func write(w http.ResponseWriter, code int, rep reply) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(rep)
}

// Client calls a relay's store.
type Client struct {
	Base string       // the relay's origin, e.g. https://relay.example
	HTTP *http.Client // nil: http.DefaultClient
}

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
	if err := json.NewDecoder(http.MaxBytesReader(nil, res.Body, 1<<20)).Decode(&rep); err != nil {
		return res.StatusCode, rep, fmt.Errorf("knock: %s: HTTP %d, %w", op, res.StatusCode, err)
	}
	if res.StatusCode == http.StatusOK || res.StatusCode == http.StatusAccepted {
		return res.StatusCode, rep, nil
	}
	for _, s := range statuses {
		if rep.Code == s.name {
			if rep.Error != s.err.Error() { // the relay's reason, e.g. a pass's
				return res.StatusCode, rep, fmt.Errorf("%w (%s)", s.err, strings.TrimPrefix(rep.Error, s.err.Error()+": "))
			}
			return res.StatusCode, rep, s.err
		}
	}
	return res.StatusCode, rep, fmt.Errorf("knock: %s: HTTP %d: %s", op, res.StatusCode, rep.Error)
}

func owner(rid RID, proof []byte) msg {
	return msg{RID: hex.EncodeToString(rid[:]), Proof: base64.RawURLEncoding.EncodeToString(proof)}
}

// Park parks rid's share with the push token (the zero Token: none) and
// a Plus pass (nil: a free park).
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

// Knock leaves a pending request at rid's share under a fresh contact.
func (c *Client) Knock(ctx context.Context, rid RID) (Contact, time.Time, error) {
	var ct Contact
	_, _ = rand.Read(ct[:])
	_, rep, err := c.call(ctx, "knock", msg{RID: hex.EncodeToString(rid[:]), Contact: hex.EncodeToString(ct[:])})
	return ct, time.Unix(rep.Until, 0), err
}

// Wait blocks until the sender answers ct's request (nil), the request is
// gone (ErrGone), or ctx ends.
func (c *Client) Wait(ctx context.Context, rid RID, ct Contact) error {
	for {
		code, _, err := c.call(ctx, "wait", msg{RID: hex.EncodeToString(rid[:]), Contact: hex.EncodeToString(ct[:])})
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
		if ct, ok := decode16(s); ok {
			cs = append(cs, ct)
		}
	}
	return cs, err
}

// Answer wakes the receiver waiting on ct.
func (c *Client) Answer(ctx context.Context, rid RID, proof []byte, ct Contact) error {
	m := owner(rid, proof)
	m.Contact = hex.EncodeToString(ct[:])
	_, _, err := c.call(ctx, "answer", m)
	return err
}

// Revoke forgets rid's share and its requests.
func (c *Client) Revoke(ctx context.Context, rid RID, proof []byte) error {
	_, _, err := c.call(ctx, "revoke", owner(rid, proof))
	return err
}
