// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// What a machine keeps of the direct-grant revokes others hand it (a
// session peer's head exchange, a revoke mailbox the relay carries), and
// what it hands on. A revoke is kept only when its signer could have
// approved a grant here, or will once the log takes entries held from
// peers (earlyApprovers), within maxRevokeSize and maxHeldRevokes; any
// other is dropped, never kept or queued. The checks run cheapest first,
// the signature last.

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"maps"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/orggossip"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

const (
	// maxRevokeSize bounds one revoke of a direct grant (SignedAct JSON):
	// an act, a signature and the signer's certificate.
	maxRevokeSize = 4 << 10
	// maxHeldRevokes bounds the revokes of one signer's key a machine
	// holds: past it that key's next revoke reaches the grant by the
	// issuer's CRL alone. A held revoke is never dropped for a new one:
	// its grant would be admitted again.
	maxHeldRevokes = 512
	// maxPassRevokes is maxHeldRevokes for a signer that may approve
	// nothing and only gave a pass this machine took (pass.go).
	// The signer gives no more passes at once (Identity.GivePass), so
	// nothing it revokes is past it (spec/passon/PassRevokes.tla).
	maxPassRevokes = 256
)

// gossipLineBytes bounds the member-log lines of one head-exchange frame
// (1 MiB of JSON, the lines in base64).
const gossipLineBytes = 512 << 10

// admitRevokes is the revokes of rs that v takes: new here, well formed,
// signed by the root or by a key whose grants the member log could honour
// (mayApprove), now or once it takes the peers' entries it holds, or by one
// that signed a step of a pass v took and that has not ended (checkPass
// follows it), within the bounds, each once.
func (v *Verifier) admitRevokes(rs [][]byte) [][]byte {
	var out [][]byte
	batch := map[string]bool{} // what out holds, by request id and signer
	more := map[string]int{}   // how many of a signer's out holds
	var st *orglog.State       // the log's
	var early map[string]bool  // earlyApprovers, once a signer needs it
	held := map[string]int{}
	v.mu.Lock()
	v.forgetOver(time.Now())
	gave := maps.Clone(v.approvers) // who signed what v checked and took: approvers, and givers of passes
	for k := range v.revLines {
		held[k[strings.LastIndex(k, " ")+1:]]++
	}
	if v.log != nil {
		st = v.log.State()
	}
	v.mu.Unlock()
	for _, r := range rs {
		if len(r) > maxRevokeSize {
			continue
		}
		var sa SignedAct
		var a GrantAct
		if json.Unmarshal(r, &sa) != nil || json.Unmarshal(sa.Body, &a) != nil || a.ID == "" {
			continue
		}
		by := rootRevoker
		if sa.Passkey != nil { // its signature, by a passkey the log names, is checked below
			if by = sa.Passkey.Key; held[by]+more[by] >= maxHeldRevokes {
				continue
			}
		} else if sa.Cert != nil {
			c, err := x509.ParseCertificate(sa.Cert)
			if err != nil {
				continue
			}
			if by, err = orglog.KeyID(c.PublicKey); err != nil || held[by]+more[by] >= maxHeldRevokes {
				continue
			}
			if !mayApprove(st, by) && !gave[by].IsZero() {
				if held[by]+more[by] >= maxPassRevokes {
					continue
				}
			} else if !mayApprove(st, by) {
				if early == nil {
					early = v.earlyApprovers()
				}
				if !early[by] { // EARLY: a signer only a peer's entries name is one too
					continue
				}
			}
		}
		v.mu.Lock()
		have := v.revLines[a.ID+" "+by] != nil
		v.mu.Unlock()
		if have || batch[a.ID+" "+by] {
			continue
		}
		if ok, _ := v.takeGrantRevoke(r, false); ok { // its signature, and not held
			batch[a.ID+" "+by] = true
			more[by]++
			out = append(out, r)
		}
	}
	return out
}

// earlyApprovers is every key that may approve on some branch of the valid
// entries v's log holds, a peer's included: an approver the log's chain
// names only later. Its grants admit no one until then, but its revoke may
// come before and not be handed again until after, so it is kept at once: it
// refuses only what its own signer approved (CrossGrant.tla
// unnamed-dropped).
func (v *Verifier) earlyApprovers() map[string]bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	keys := map[string]bool{}
	if v.log == nil {
		return keys
	}
	for st := range v.log.HeldStates() {
		for key := range st.Machines {
			if mayApprove(st, key) {
				keys[key] = true
			}
		}
	}
	return keys
}

// passkeySigner is the approver key whose passkey signed revoke sa
// (VerifyPasskeyAct), by the log's chain or, as earlyApprovers, by a
// branch of the valid entries held from peers. v holds a log. Callers
// hold mu.
func (v *Verifier) passkeySigner(sa SignedAct) (orglog.Passkey, error) {
	k, err := VerifyPasskeyAct(v.log.State(), sa)
	if err == nil {
		return k, nil
	}
	for st := range v.log.HeldStates() {
		if k, e := VerifyPasskeyAct(st, sa); e == nil {
			return k, nil
		}
	}
	return orglog.Passkey{}, err
}

// mayApprove: the log admits key, and its person is a named approver of
// some service or key is an admin's (ApprovesAny): the keys whose approval
// CheckGrant or CheckCrossGrant can take, so the only ones whose revoke
// can end a grant.
func mayApprove(st *orglog.State, key string) bool {
	if st == nil {
		return false
	}
	m, ok := st.Admits(key)
	if !ok || m.Person == "" {
		return false
	}
	if ApprovesAny(st, key) {
		return true
	}
	for _, people := range st.Approvers {
		if slices.Contains(people, m.Person) {
			return true
		}
	}
	return false
}

// gossipRevokes is the revokes one Gossip carries, at most
// orggossip.MaxGossipRevokes: all of them when they fit, else the newest
// half and as many of the older ones from a random place on, so each one
// held travels, whatever else is held. Callers hold mu.
func (v *Verifier) gossipRevokes() [][]byte {
	var all [][]byte // oldest first
	for _, k := range v.revOrder {
		if l := v.revLines[k]; len(l) <= maxRevokeSize {
			all = append(all, l)
		}
	}
	const most, newest = orggossip.MaxGossipRevokes, orggossip.MaxGossipRevokes / 2
	if len(all) <= most {
		return all
	}
	old := all[:len(all)-newest]
	out := slices.Clone(all[len(all)-newest:])
	from := 0
	if n, err := rand.Int(rand.Reader, big.NewInt(int64(len(old)))); err == nil {
		from = int(n.Int64())
	}
	for i := range most - newest {
		out = append(out, old[(from+i)%len(old)])
	}
	return out
}

// frameLines is the first lines of es (lowest first) one frame carries:
// at most orggossip.MaxGossipEntries, of at most budget bytes in all. A
// line over budget alone is passed over, so it never stops the exchange.
func frameLines(es [][]byte, budget int) [][]byte {
	out := [][]byte{}
	size := 0
	for _, l := range es {
		if len(l) > budget {
			continue
		}
		if len(out) == orggossip.MaxGossipEntries || size+len(l) > budget {
			break
		}
		size += len(l)
		out = append(out, bytes.Clone(l))
	}
	return out
}
