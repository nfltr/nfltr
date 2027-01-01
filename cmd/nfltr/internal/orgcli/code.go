// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// Add codes on the member log (relay docs root-held-membership section 1,
// the member log): the issuer signs no machine in; a code is a one-shot key an
// entry of the log authorises (signed by the root at nfltr org init, by
// this machine's organisation key for its own person within its own
// groups at nfltr org token), and the new machine's redeem entry, signed
// by the code's key, adds its own key. The code travels as a token:
// codePrefix<org id>.<seed>.<name>.

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

const codePrefix = "nfltr-org-code-v1."

// ownerPerson is the person the member log names for the owner's machines
// (orgpki.OwnerPerson; the leaf of one the owner's code enrolled names it
// too, so the relay counts it the owner's).
func ownerPerson(orgID string) string { return orgpki.OwnerPerson(orgID) }

// formatCode is the token of the code key for a machine name of orgID.
func formatCode(orgID string, key ed25519.PrivateKey, name string) string {
	return codePrefix + orgID + "." + base64.RawURLEncoding.EncodeToString(key.Seed()) + "." + name
}

// parseCode is formatCode's parts; ok false for another token.
func parseCode(tok string) (orgID string, key ed25519.PrivateKey, name string, ok bool, err error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(tok), codePrefix)
	if !ok {
		return "", nil, "", false, nil
	}
	parts := strings.SplitN(rest, ".", 3)
	if len(parts) != 3 || parts[0] == "" || parts[2] == "" {
		return "", nil, "", true, errors.New("not an nfltr organisation code")
	}
	seed, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil || len(seed) != ed25519.SeedSize {
		return "", nil, "", true, errors.New("not an nfltr organisation code")
	}
	return parts[0], ed25519.NewKeyFromSeed(seed), parts[2], true, nil
}

// ownCode is the scope of the code for the owner's own machine (nfltr org
// init makes it and redeems it at once, on the machine that holds the
// root): any name, the groups gs and every power, as the root's own
// machine holds.
func ownCode(owner string, gs []string) orglog.Code {
	return orglog.Code{Person: owner, Names: []string{"*"}, Groups: gs, May: orglog.Powers()}
}

// codeEntry is a code entry of scope (its person, names, groups, powers
// and uses) until expires, signed by s on the head of the log whose chain
// is ch, and the code's key.
func codeEntry(s crypto.Signer, ch [][]byte, scope orglog.Code, expires time.Time, now time.Time) ([]byte, ed25519.PrivateKey, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	k, err := orglog.EncodeKey(pub)
	if err != nil {
		return nil, nil, err
	}
	org, prev, n, err := head(ch)
	if err != nil {
		return nil, nil, err
	}
	scope.Key, scope.Groups, scope.Expires = k, append([]string{}, scope.Groups...), expires.UTC().Format(time.RFC3339)
	line, err := orgpki.SignLogEntry(s, org, prev, n, orglog.OpCode, scope, now)
	return line, key, err
}

// head is the log id and head (id, n) of the chain ch.
func head(ch [][]byte) (org, prev string, n uint64, err error) {
	if len(ch) == 0 {
		return "", "", 0, errors.New("the organisation's member log is empty")
	}
	g, err := orglog.Parse(ch[0])
	if err != nil {
		return "", "", 0, err
	}
	last, err := orglog.Parse(ch[len(ch)-1])
	if err != nil {
		return "", "", 0, err
	}
	return g.ID(), last.ID(), last.N, nil
}

// makeCode is the code ask names in groups on the issuer iss here (its
// directory locked by the caller), appended to the log at once (this
// process holds the issuer's lock: the sequencer's compare-and-set is the
// append's own), and the code entry's id. Signed by this machine's
// organisation key, for its person, inside what its own entry holds
// (outside refuses the rest before anything is signed); on an issuer's
// machine that is no member itself, by the root (its prompt), for the
// owner.
func makeCode(iss *orgpki.Issuer, e env, ask CodeAsk, groups []string, now time.Time) (tok, id string, err error) {
	name := ask.Name
	if out := slices.DeleteFunc(slices.Clone(groups), func(g string) bool { return slices.Contains(iss.Groups(), g) }); len(out) > 0 {
		return "", "", fmt.Errorf("%w: groups %v are outside the issuer's policy %v", orgpki.ErrRefused, out, iss.Groups())
	}
	for _, m := range iss.MemberLogState().Machines {
		if m.Machine == name {
			return "", "", fmt.Errorf("%w: %s is enrolled already: a machine joins again under a new name (a revoked name is never certified again)", orgpki.ErrRefused, name)
		}
	}
	var signer crypto.Signer
	person := ownerPerson(iss.OrgID())
	if m, err := orgmachine.Open(filepath.Join(e.dir, "machine")); err == nil { // orgmachine.Dir of the config directory, as nfltr org join's
		cert, key := m.Current()
		kid, err := orglog.KeyID(cert.PublicKey)
		if err != nil {
			return "", "", err
		}
		me, ok := iss.MemberLogState().Admits(kid)
		if !ok {
			return "", "", errors.New("the organisation's member log does not admit this machine's key: it signs no code")
		}
		if err := outside(iss.MemberLogState(), iss.OrgID(), kid, ask, ask.scope(me.Person, groups)); err != nil {
			return "", "", err
		}
		signer, person = key, me.Person
	}
	if ask.Confirm != nil {
		if err := ask.Confirm(ask.made(groups)); err != nil {
			return "", "", err
		}
	}
	if signer == nil {
		keys, err := rootKeysOf(iss.RootKind(), e)
		if err != nil {
			return "", "", err
		}
		if signer, err = keys.Open(iss.RootLabel(), iss.Root().PublicKey, fmt.Sprintf("Let a new machine join as %s in groups %s, in organisation %s?", name, strings.Join(groups, ","), iss.OrgID())); err != nil {
			return "", "", err
		}
	}
	line, code, err := codeEntry(signer, iss.MemberLog(), ask.scope(person, groups), now.Add(ask.ttl()), now)
	if err != nil {
		return "", "", err
	}
	if _, err := iss.AppendLog(line, now); err != nil {
		return "", "", fmt.Errorf("the code for %s: %w", name, err)
	}
	if ent, err := orglog.Parse(line); err == nil {
		id = shortID(ent.ID())
	}
	return formatCode(iss.OrgID(), code, name), id, nil
}

// rootLogged has root sign op over body on the head of the member log the
// issuer published (pinned to the root rootPub) and the issuer append it,
// catching up and signing again when the log moved (orgenrol.Append): the
// root's entry of nfltr access approvers.
// An organisation whose issuer publishes no log takes none.
func rootLogged(ctx context.Context, mb orgenrol.Mailbox, orgID string, rootPub crypto.PublicKey, root crypto.Signer, op string, body any, now time.Time) error {
	l, err := orgenrol.ReadLog(ctx, mb, orgID, rootPub, 0)
	if err != nil || l == nil {
		return err
	}
	return orgenrol.Append(ctx, mb, orgID, l, func(prev string, n uint64) ([]byte, error) {
		return orgpki.SignLogEntry(root, orgpki.LogID(l), prev, n, op, body, now)
	}, orgenrol.AnswerWait)
}

// FormatCode is the token of an add code's key for a machine name of the
// organisation orgID (orgclitest's fixtures make the first machine's, as
// nfltr org init does).
func FormatCode(orgID string, key ed25519.PrivateKey, name string) string {
	return formatCode(orgID, key, name)
}
