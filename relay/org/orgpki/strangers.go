// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// What the issuer does for a request before it knows who sent it: anyone
// the relay lets post reaches it. A member-log entry's signer is checked
// against the keys the log names (signerIndex) before the log is built
// again and with no lock of the issuer held, and a refusal is logged short
// and at most maxStrangerRefusals times in OrderLife (refuseStranger). A
// member's refusals are bounded too (refuse), so no sender makes the log
// grow by asking what is refused.

import (
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

const (
	// maxStrangerRefusals bounds the refused requests of senders the
	// issuer does not know that its log holds for each OrderLife, as
	// MaxCrossRequests bounds their open ones; the rest are counted.
	maxStrangerRefusals = MaxCrossRequests
	// maxSenderRefusals bounds those of one machine or person it knows.
	maxSenderRefusals = 64
	// maxCrossRequestSize bounds a grant request (its act, signature and
	// certificate), a member's as another organisation's: the log and the
	// status hold an open one whole.
	maxCrossRequestSize = 16 << 10
	// maxRefusalField and maxRefusalReason bound what a refusal repeats
	// of a stranger's request.
	maxRefusalField  = 64
	maxRefusalReason = 300
	// maxLoggedField bounds each field of any refusal's line (bounded).
	maxLoggedField = 1 << 10
)

// refusals counts the refusals of one sender (or of all strangers) logged
// since from, and those that were not since the last that was.
type refusals struct {
	from            time.Time
	logged, dropped int
}

// refuseStranger is refuse for a request whose sender the issuer does not
// know: what is logged is short whatever was sent, and past
// maxStrangerRefusals in OrderLife nothing is written. Callers hold mu.
func (i *Issuer) refuseStranger(e Entry, reason string) error {
	reason = clip(reason, maxRefusalReason)
	err := fmt.Errorf("%w: %s", ErrRefused, reason)
	short := Entry{Time: e.Time, Act: ActRefused, Name: clip(e.Name, maxRefusalField), Actor: clip(e.Actor, maxRefusalField), Reason: reason}
	for to, from := range map[*string]string{&short.Token: e.Token, &short.Serial: e.Serial, &short.Person: e.Person, &short.App: e.App, &short.IdP: e.IdP, &short.Subject: e.Subject} {
		*to = clip(from, maxRefusalField)
	}
	if g := e.Grant; g != nil {
		short.Grant = &GrantEntry{ID: clip(g.ID, maxRefusalField), Digest: g.Digest, VID: clip(g.VID, maxRefusalField)}
	}
	if lerr := i.logRefusal(&i.strangers, maxStrangerRefusals, short); lerr != nil {
		return errors.Join(err, lerr)
	}
	return err
}

// logRefusal logs e unless r has most in OrderLife: then it is counted, and
// the next one logged says how many were not. Callers hold mu.
func (i *Issuer) logRefusal(r *refusals, most int, e Entry) error {
	if since := e.Time.Sub(r.from); since < 0 || since >= OrderLife {
		r.from, r.logged = e.Time, 0
	}
	if r.logged >= most {
		r.dropped++
		return nil
	}
	if r.dropped > 0 {
		e.Reason += fmt.Sprintf(" (%d more refused since the last one logged)", r.dropped)
	}
	if err := i.commit(e); err != nil {
		return err
	}
	r.logged, r.dropped = r.logged+1, 0
	return nil
}

// bounded is a refusal's line with each field a request filled cut to
// maxLoggedField: a request may be as long as the relay carries, and its
// refusal stays in the issuer's log for good.
func bounded(e Entry) Entry {
	for _, s := range []*string{&e.Name, &e.MachineID, &e.Person, &e.App, &e.Serial, &e.From, &e.Key, &e.Token, &e.IdP, &e.Subject, &e.ClientID, &e.Role, &e.Invite, &e.Actor, &e.Reason} {
		*s = clip(*s, maxLoggedField)
	}
	if e.Grant != nil {
		g := *e.Grant
		for _, s := range []*string{&g.ID, &g.Who, &g.Where, &g.Service, &g.Reason, &g.Digest, &g.Serial, &g.VOrg, &g.VID, &g.Intro} {
			*s = clip(*s, maxLoggedField)
		}
		if len(g.Req) > maxCrossRequestSize { // cut short they would not parse
			g.Req = ""
		}
		if len(g.Genesis) > maxCrossRequestSize {
			g.Genesis = ""
		}
		e.Grant = &g
	}
	return e
}

// clip is s in at most n bytes, whole characters.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "..."
}

// signerIndex is every key the member log's lines name, by KeyID: a line
// signed by any other is refused with one lookup. It decides no more than
// that: the log checks a signer's authority (orglog Append). It has its
// own lock, so a check waits for no operation of the issuer.
type signerIndex struct {
	mu   sync.RWMutex
	keys map[string]signerKey
}

type signerKey struct {
	pub     crypto.PublicKey
	oneShot bool // an invite's or a code's
}

// add indexes the keys lines name; reset drops the ones before.
func (x *signerIndex) add(reset bool, lines ...[]byte) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if reset || x.keys == nil {
		x.keys = map[string]signerKey{}
	}
	for _, line := range lines {
		e, err := orglog.Parse(line)
		if err != nil {
			continue
		}
		var b struct {
			Key, Root string
			Recovery  []string
			Act       struct{ Key string }
		}
		if json.Unmarshal(e.Body, &b) != nil {
			continue
		}
		for _, k := range append([]string{b.Key, b.Root, b.Act.Key}, b.Recovery...) {
			der, err := base64.StdEncoding.DecodeString(k)
			if err != nil || k == "" {
				continue
			}
			pub, err := x509.ParsePKIXPublicKey(der) // a removal's Key is a KeyID, no key
			if err != nil {
				continue
			}
			if id, err := orglog.KeyID(pub); err == nil {
				x.keys[id] = signerKey{pub, e.Op == orglog.OpInvite || e.Op == orglog.OpCode}
			}
		}
	}
}

// inviteOf is the roster's id (inviteID) of the one-shot key whose KeyID is
// id; "" when the log names no such Ed25519 key.
func (x *signerIndex) inviteOf(id string) string {
	x.mu.RLock()
	defer x.mu.RUnlock()
	if pub, ok := x.keys[id].pub.(ed25519.PublicKey); ok {
		return inviteID(pub)
	}
	return ""
}

// check is nil when a key the log names signed e (an invite's or a code's
// alone, for a join or a redeem), or no log is held yet.
func (x *signerIndex) check(e *orglog.Entry) error {
	x.mu.RLock()
	k, ok := x.keys[e.By]
	none := len(x.keys) == 0
	x.mu.RUnlock()
	switch oneShot := e.Op == orglog.OpJoin || e.Op == orglog.OpRedeem; {
	case none:
		return nil
	case !ok || oneShot && !k.oneShot:
		return fmt.Errorf("%w: %s entry %d: its signer is no key of the member log that signs one", orglog.ErrAuthority, e.Op, e.N)
	}
	return e.Verify(k.pub)
}

// CheckLogEntry is nil when a key the issuer's member log names signed
// line: what AppendLog checks first, with no lock an issuer operation
// holds.
func (i *Issuer) CheckLogEntry(line []byte) error {
	e, err := orglog.Parse(line)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRefused, err)
	}
	if err := i.signers.check(e); err != nil {
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	return nil
}

// CheckEnrolEntry is nil when req's entry is a join, a redeem or a pair
// for req's own key, signed by a key the issuer's member log names: what
// EnrolByLog checks first, with no lock an issuer operation holds.
func (i *Issuer) CheckEnrolEntry(req EnrolRequest) error {
	_, _, _, err := i.enrolEntry(req)
	return err
}

// enrolEntry is req's entry, the machine it names and req's key, checked
// as CheckEnrolEntry says; on an error e and j hold what was read.
func (i *Issuer) enrolEntry(req EnrolRequest) (e *orglog.Entry, j orglog.Join, pub ed25519.PublicKey, err error) {
	refused := func(why string) error { return fmt.Errorf("%w: %s", ErrRefused, clip(why, maxRefusalReason)) }
	e, err = orglog.Parse(req.Entry)
	if err != nil {
		return nil, j, nil, refused("the join entry: " + err.Error())
	}
	switch e.Op {
	case orglog.OpJoin, orglog.OpRedeem:
		if err := json.Unmarshal(e.Body, &j); err != nil {
			return e, j, nil, refused("the join entry: " + err.Error())
		}
	case orglog.OpPair: // a phone's pair act for this key (relay-core spec/PairQr.tla)
		var p orglog.Pair
		if err := json.Unmarshal(e.Body, &p); err != nil {
			return e, j, nil, refused("the pair entry: " + err.Error())
		}
		j = orglog.Join{Key: p.Act.Key, Machine: p.Machine}
	default:
		return e, j, nil, refused("an enrolment's entry is a join, a redeem or a pair, not " + e.Op)
	}
	cr, err := parseCSR(req.CSR)
	if err != nil {
		return e, j, nil, refused("CSR: " + err.Error())
	}
	pub = cr.PublicKey.(ed25519.PublicKey)
	if k, err := orglog.EncodeKey(pub); err != nil || k != j.Key { // the relay cannot attach another key to the entry
		return e, j, nil, refused("the entry is for another key than the request's")
	}
	if err := i.signers.check(e); err != nil {
		return e, j, nil, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	return e, j, pub, nil
}
