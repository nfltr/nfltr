// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr up pairs a computer by a phone (package pairup, relay-core
// spec/PairQr.tla; relay org/orgenrol.JoinByPair): the organisation's
// issuer serves over the in-process relay, a fake phone (an app approver
// key of alice) commits over an in-memory pair channel, signs the pair act
// of the computer's Ed25519 key, has the root carry it into the member log
// and hands the bundle. Enter enrols the computer for real: certified as
// alice's, in no group but her own (OwnGroupOnly). Every refusal names
// nfltr up and leaves the computer's enrolment directory absent.

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
	"github.com/nfltr/nfltr/relaycore/core/pair"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/pairup"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
)

// pairPipe is one end of an in-memory pair channel.
type pairPipe struct {
	in  <-chan pairRec
	out chan<- pairRec
}

type pairRec struct {
	t pair.RecType
	b []byte
}

func pairPipes() (pairPipe, pairPipe) {
	a, b := make(chan pairRec, 4), make(chan pairRec, 4)
	return pairPipe{in: a, out: b}, pairPipe{in: b, out: a}
}

func (p pairPipe) Send(ctx context.Context, t pair.RecType, b []byte) error {
	select {
	case p.out <- pairRec{t, b}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p pairPipe) Recv(ctx context.Context) (pair.RecType, []byte, error) {
	select {
	case r := <-p.in:
		return r.t, r.b, nil
	case <-ctx.Done():
		return "", nil, ctx.Err()
	}
}

// pairRelay is pairup.Relay over the harness's relay: one session on an
// in-memory channel whose other end the phone takes.
type pairRelay struct {
	mb    orgenrol.Mailbox
	phone chan pairPipe
	sess  chan pairup.Session
}

func (r *pairRelay) Open(_ context.Context, machine crypto.PublicKey) (pairup.Session, error) {
	q, err := pair.NewQR("relay.example", machine)
	if err != nil {
		return pairup.Session{}, err
	}
	comp, phone := pairPipes()
	s := pairup.Session{QR: q, Exp: time.Now().Add(pair.Life - time.Minute), Ch: comp} // the act's exp within the issuer's PairLife
	r.phone <- phone
	r.sess <- s
	return s, nil
}

func (r *pairRelay) Mailbox(pair.Bundle) (orgenrol.Mailbox, error) { return r.mb, nil }

// rootAppend has the root carry one entry into the member log.
func (h *harness) rootAppend(t *testing.T, op string, body func(logID string) any) uint64 {
	t.Helper()
	ctx, cancel := stalltest.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	v, err := readAccess(ctx, h.env)
	if err != nil {
		t.Fatal(err)
	}
	var root *ecdsa.PrivateKey
	for _, k := range h.keys.keys {
		root = k
	}
	mb := transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember)
	l, err := orgenrol.ReadLog(ctx, mb, v.policy.OrgID, v.pins.Root.PublicKey, 0)
	if err != nil || l == nil {
		t.Fatalf("the member log: %v", err)
	}
	var pos uint64
	if err := orgenrol.Append(ctx, mb, v.policy.OrgID, l, func(prev string, n uint64) ([]byte, error) {
		pos = n + 1 // the entry signed on head n
		return orgpki.SignLogEntry(root, orgpki.LogID(l), prev, n, op, body(orgpki.LogID(l)), h.clock())
	}, orgenrol.AnswerWait); err != nil {
		t.Fatalf("the root's %s entry: %v", op, err)
	}
	return pos
}

// phone is alice's app: it scans the QR, commits, signs the pair act of
// person, has the root carry it and hands the bundle (edit changes it
// first). It returns the confirm words it shows.
func (h *harness) phone(t *testing.T, r *pairRelay, app *ecdsa.PrivateKey, person string, edit func(*pair.Bundle)) <-chan string {
	words := make(chan string, 1)
	st := h.ok("status")
	fp := func(k string) []byte {
		b, err := hex.DecodeString(strings.TrimPrefix(field(t, st, k), "sha256:"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	rootFP, recFP := fp("root"), fp("recovery")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	go func() {
		defer cancel()
		defer close(words)
		ch, s := <-r.phone, <-r.sess
		v, err := readAccess(ctx, h.env)
		if err != nil {
			t.Error(err)
			return
		}
		p := pair.Phone{SID: s.QR.SID, Secret: s.QR.Secret[:], FP: &s.QR.FP, Org: v.policy.OrgID, Root: v.pins.Root.PublicKey}
		off, err := p.ReadOffer(ctx, ch)
		if err != nil {
			t.Errorf("the phone's offer: %v", err)
			return
		}
		w, err := p.Commit(ctx, ch, off)
		if err != nil {
			t.Errorf("the phone's commit: %v", err)
			return
		}
		mk, _ := orglog.EncodeKey(off.Key)
		approver, _ := orglog.KeyID(app.Public())
		pos := h.rootAppend(t, orglog.OpPair, func(logID string) any {
			act := orglog.PairAct{Org: logID, Person: person, Key: mk, Sid: base64.RawURLEncoding.EncodeToString(s.QR.SID[:]), Exp: s.Exp.UTC().Format(time.RFC3339)}
			sig, err := orglog.SignPairAct(app, act)
			if err != nil {
				t.Error(err)
			}
			return orglog.Pair{Act: act, Machine: off.Offer.Hostname, Approver: approver, Sig: sig}
		})
		b := pair.Bundle{Org: v.policy.OrgID, RootFP: rootFP, RecoveryFP: recFP, Relay: "relay.example", Person: person, LogPos: pos}
		if edit != nil {
			edit(&b)
		}
		if err := p.SendBundle(ctx, ch, b); err != nil {
			t.Error(err)
		}
		words <- strings.Join(w[:], " ")
	}()
	return words
}

func TestUpPairJoins(t *testing.T) {
	h, relay := grantSetup(t)
	h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	app, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ak, _ := orglog.EncodeKey(app.Public())
	h.rootAppend(t, orglog.OpApproverKey, func(string) any {
		return orglog.ApproverKey{Key: ak, Person: "alice@example.com", Scope: []string{"machine:alice-mac/web"}}
	})

	// run is nfltr up's pairing on a computer of its own (its own config
	// directory) with answer typed at the question ("ctrl-c": the
	// context ends; "none": nothing until the wait); host is its name, one
	// per computer (the log takes a machine name once).
	run := func(t *testing.T, host, answer string, edit func(*pair.Bundle)) (out, words, dir string, key ed25519.PrivateKey, err error) {
		t.Helper()
		r := &pairRelay{mb: transportcli.DeclareOrg(relay, mailboxclient.ShareMember), phone: make(chan pairPipe, 1), sess: make(chan pairup.Session, 1)}
		w := h.phone(t, r, app, "alice@example.com", edit)
		_, key, _ = ed25519.GenerateKey(rand.Reader)
		dir = filepath.Join(t.TempDir(), "org", "machine")
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		var b syncBuf
		f := pairup.Flow{Relay: r, Key: key, Dir: dir, Hostname: host, OS: "linux", Out: &b, Wait: 300 * time.Millisecond,
			Answer: func(actx context.Context) (string, error) {
				switch answer {
				case "ctrl-c":
					cancel()
					<-actx.Done()
					return "", actx.Err()
				case "none":
					<-actx.Done()
					return "", actx.Err()
				}
				return answer, nil
			}}
		err = f.Run(ctx)
		return b.String(), <-w, dir, key, err
	}
	const fresh = "not joined. For a fresh QR: nfltr up"

	t.Run("enter joins", func(t *testing.T) {
		out, words, dir, key, err := run(t, "laptop", "\n", nil)
		if err != nil {
			t.Fatalf("Enter: %v\n%s", err, out)
		}
		if !strings.Contains(out, "("+words+") as alice@example.com?") || !strings.Contains(out, "Press Enter only if your phone shows these same words.") {
			t.Errorf("the question does not show the phone's words %q:\n%s", words, out)
		}
		if !strings.Contains(out, "paired to alice@example.com in ") || !strings.Contains(out, "Next: nfltr daemon install") {
			t.Errorf("the success line:\n%s", out)
		}
		m, err := orgmachine.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := m.Current()
		if c == nil || !key.Public().(ed25519.PublicKey).Equal(c.PublicKey) {
			t.Fatal("the enrolment does not certify the computer's machine key")
		}
		if orgid.PersonOf(c) != "alice@example.com" || c.Subject.CommonName != "laptop" || len(c.Subject.OrganizationalUnit) != 0 {
			t.Errorf("certified %s person %q groups %v, want laptop, alice's, in her own group only", c.Subject.CommonName, orgid.PersonOf(c), c.Subject.OrganizationalUnit)
		}
		id, _ := orglog.KeyID(key.Public())
		st := h.memberState(t)
		if mm, ok := st.Admits(id); !ok || mm.Person != "alice@example.com" || len(mm.Groups) != 0 {
			t.Errorf("the member log admits %+v (%v), want alice's laptop in no group", mm, ok)
		}
	})

	for _, tc := range []struct {
		name, answer, want string
		edit               func(*pair.Bundle)
	}{
		{name: "ctrl-c", answer: "ctrl-c", want: "stopped"},
		{name: "no answer", answer: "none", want: "no answer"},
		{name: "another answer", answer: "y\n", want: "not Enter"},
		// the unsigned bundle says bob: the signed entry is alice's
		{name: "bundle person", answer: "\n", want: "the signed entry pairs alice@example.com", edit: func(b *pair.Bundle) { b.Person = "bob@example.com" }},
		{name: "bundle position", answer: "\n", want: "not this computer's pair act", edit: func(b *pair.Bundle) { b.LogPos-- }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _, dir, _, err := run(t, strings.ReplaceAll(tc.name, " ", "-"), tc.answer, tc.edit)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.HasSuffix(err.Error(), fresh) {
				t.Errorf("err %v, want %q ending %q\n%s", err, tc.want, fresh, out)
			}
			if _, err := orgmachine.Open(dir); err == nil {
				t.Errorf("a refusal enrolled the computer at %s", dir)
			}
		})
	}
}
