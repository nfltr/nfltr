// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
)

// markedBox is a relay whose copy of the CRL says it is incomplete, and whose
// mailbox never pushes: only a read of it asked for (no wait) gives the CRL.
type markedBox struct {
	copy []byte
	box  *atomic.Pointer[[]byte]
}

func (b markedBox) Pull(ctx context.Context, _ string, _ uint64, _ int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	if wait > 0 {
		<-ctx.Done()
		return nil, "", ctx.Err()
	}
	p := b.box.Load()
	if p == nil {
		return nil, "", nil
	}
	return []mailboxmsg.Envelope{{Seq: 1, Payload: *p}}, "", nil
}

func (b markedBox) OrgCRL(context.Context, string) ([]byte, error) { return b.copy, nil }

// The relay's copy says "incomplete: read the mailbox", and the machine does,
// each time it reads the mark: it learns a revoke no push brought (CrlCarriers.tla ReadCopy, mutant
// mark-not-read).
func TestFollowReadsTheMailboxWhenTheCopyIsIncomplete(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newFollowRig(t)
		mb := markedBox{box: new(atomic.Pointer[[]byte])}
		publish := func(der []byte) {
			b, err := json.Marshal(CRLMessage{CRL: der, Issuer: r.o.iss.Raw})
			check(t, err)
			mb.box.Store(&b)
		}
		taken := func(changed <-chan struct{}, what string) {
			t.Helper()
			select {
			case <-changed:
			case <-time.After(10 * time.Second):
				t.Fatal("a copy that says it is incomplete did not send the machine to the mailbox: " + what)
			}
		}
		der := r.o.crl(t, time.Now())
		crl, err := x509.ParseRevocationList(der)
		check(t, err)
		publish(der)
		mark, err := SignCRLMark(ed25519.NewKeyFromSeed(make([]byte, 32)), r.cli.OrgID(), crl)
		check(t, err)
		mb.copy, err = json.Marshal(CRLMessage{Issuer: r.o.iss.Raw, Incomplete: &mark})
		check(t, err)
		changed := r.cli.Changed()
		goFollow(t, func(ctx context.Context) { followCRL(ctx, mb, r.cli, 20*time.Millisecond, time.Now, quiet()) })
		taken(changed, "the first list")
		changed = r.cli.Changed()
		r.o.revoke(r.web)
		publish(r.o.crl(t, time.Now()))
		taken(changed, "the next one, which revokes")
		if r.checksWeb() == nil {
			t.Fatal("a revoked machine still checks")
		}
		// No CRL there: the reader says so, and never takes the mark for a list.
		if _, err := WholeCRL(t.Context(), markedBox{box: new(atomic.Pointer[[]byte])}, r.cli.OrgID(), mb.copy); err == nil || !strings.Contains(err.Error(), "incomplete") {
			t.Errorf("an incomplete copy and an empty mailbox: %v", err)
		}
	})
}

// A mark is its issuer's, of one organisation, and nothing else it signs.
func TestCRLMarkIsTheIssuersOfTheOrganisation(t *testing.T) {
	t.Parallel()
	o := newTestOrg(t, time.Now())
	crl, err := x509.ParseRevocationList(o.crl(t, time.Now()))
	check(t, err)
	pub, key, err := ed25519.GenerateKey(nil)
	check(t, err)
	issuer := &x509.Certificate{PublicKey: pub}
	mark, err := SignCRLMark(key, "o-1", crl)
	check(t, err)
	if m, err := mark.Verify(issuer, "o-1"); err != nil || m.Number != crl.Number.Int64() || !m.Next.Equal(crl.NextUpdate) {
		t.Fatalf("the issuer's mark: %+v, %v", m, err)
	}
	if _, err := mark.Verify(issuer, "o-2"); err == nil {
		t.Error("the mark counts for another organisation")
	}
	if _, err := mark.Verify(o.iss, "o-1"); err == nil {
		t.Error("the mark counts for another issuer")
	}
	bare := SignedCRLMark{Body: mark.Body, Sig: ed25519.Sign(key, mark.Body)}
	if _, err := bare.Verify(issuer, "o-1"); err == nil {
		t.Error("a signature over the same bytes without the mark's prefix counts")
	}
	if b, err := json.Marshal(CRLMessage{CRL: []byte{1}, Issuer: []byte{2}}); err != nil || string(b) != `{"crl":"AQ==","issuer":"Ag=="}` {
		t.Errorf("a message with a CRL changed its form: %s %v", b, err)
	}
}
