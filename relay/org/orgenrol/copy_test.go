// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

var errMailboxDown = errors.New("mailbox: 502 bad gateway")

// errDeaf: the relay refuses the reader's credential (relay.deaf).
var errDeaf = errors.New("mailbox: 403 invalid credential")

// copyRelay is the test relay with its copy of each organisation's CRL
// (the relay server's /api/v1/org-crl/<org id>): the issuer puts it
// (CRLCopyWriter), members read it (CRLCopy); it takes at most maxCopy, as
// the relay server's. A fleet without it has the
// mailbox alone (the push and backstop tests).
type copyRelay struct{ *relay }

const maxCopy = 64 << 10

func (r copyRelay) PutOrgCRL(_ context.Context, orgID string, msg []byte) error {
	if len(msg) > maxCopy {
		return &mailboxclient.Error{HTTPStatus: http.StatusRequestEntityTooLarge, Message: "the CRL copy is larger than 65536 bytes"}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.copies == nil {
		r.copies = map[string][]byte{}
	}
	r.copies[orgID] = slices.Clone(msg)
	return nil
}

func (r copyRelay) OrgCRL(_ context.Context, orgID string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.copies[orgID], nil
}

// With the mailbox service down, a revoke reaches the machine through the
// relay's copy: the issuer puts it although the mailbox refuses the
// publish, the keeper reads it (CrlCarriers.tla CurrentWithoutMailbox;
// mutant mailbox-only, the code before 2026-11-20: the 2026-11-19 mailbox
// outage lapsed every member's CRL after an hour).
func TestRevokeReachesTheMachineWhileTheMailboxIsDown(t *testing.T) {
	f := newFleetWith(t, func(f *fleet) { f.copy = true })
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	keep(t, ctx, f.keeper())
	f.relay.mu.Lock()
	f.relay.down = true
	f.relay.mu.Unlock()
	cur, _ := f.m.Current()
	changed := f.m.Changed()
	if _, err := orgissuer.RevokeMachines(f.org.dir, []string{"m-web-1"}, f.clk.Now()); err != nil {
		t.Fatal(err)
	}
	f.untilRefused(t, cur, changed, hang, "the revoke did not reach the machine while the mailbox was down")
}

// A CRL too long for the relay's copy: the issuer puts its mark there, not
// the older list with no word of it, and the machine still learns the revoke
// (CrlCarriers.tla FullFrom, mutant cut-in-silence). A restore is told when
// the mailbox holds an older list than the mark names.
func TestTooLongACRLMarksTheCopy(t *testing.T) {
	t.Parallel()
	f := newFleetWith(t, func(f *fleet) { f.copy, f.copyMost = true, 1200 })
	mark := func() (n int64) {
		f.relay.mu.Lock()
		defer f.relay.mu.Unlock()
		return markedCRL(f.relay.copies[f.org.id], f.org.root(t), f.org.id, f.clk.Now())
	}
	if n := mark(); n != 0 {
		t.Fatalf("a short CRL is marked incomplete (%d)", n)
	}
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	keep(t, ctx, f.keeper())
	cur, _ := f.m.Current()
	pair, err := tls.LoadX509KeyPair(filepath.Join(f.dir, orgmachine.CertFile), filepath.Join(f.dir, orgmachine.KeyFile))
	check(t, err)
	f.org.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
		for range 20 {
			_, k, err := ed25519.GenerateKey(rand.Reader)
			check(t, err)
			csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
			check(t, err)
			_, err = iss.Renew(orgpki.NewRenewRequest(cur.Raw, pair.PrivateKey.(ed25519.PrivateKey), csr), f.clk.Now())
			check(t, err)
		}
	})
	changed := f.m.Changed()
	if _, err := orgissuer.RevokeMachines(f.org.dir, []string{"m-web-1"}, f.clk.Now()); err != nil {
		t.Fatal(err)
	}
	f.untilRefused(t, cur, changed, hang, "the revoke did not reach the machine")
	eventually(t, "the copy says it is incomplete", func() bool { return mark() > 0 })
	eventually(t, "the mailbox holds the CRL the mark names", func() bool {
		p, err := Published(ctx, copyRelay{f.relay}, f.org.root(t), f.clk.Now())
		return err == nil && p.CRL != nil
	})
	// The mailbox put back to an older CRL: the restore must not take it for
	// the newest.
	f.relay.mu.Lock()
	f.relay.down = true
	f.relay.mu.Unlock()
	if p, err := Published(ctx, copyRelay{f.relay}, f.org.root(t), f.clk.Now()); err == nil || !strings.Contains(err.Error(), "too long for it") || p.Newest != mark() {
		t.Errorf("the published state while the mailbox lacks the marked CRL: newest %d, want %d, %v", p.Newest, mark(), err)
	}
}

// pushless loses every message a follow waits for; a read that does not wait
// is answered. reads counts those of the relay's copy.
type pushless struct {
	copyRelay
	reads *atomic.Int32
}

func (r pushless) OrgCRL(ctx context.Context, orgID string) ([]byte, error) {
	defer r.reads.Add(1)
	return r.copyRelay.OrgCRL(ctx, orgID)
}

func (r pushless) Pull(ctx context.Context, box string, after uint64, n int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	if wait > 0 {
		<-ctx.Done()
		return nil, "", ctx.Err()
	}
	return r.copyRelay.Pull(ctx, box, after, n, wait)
}

// The relay's copy says "incomplete: read the mailbox" and no push of the
// mailbox comes: the machine reads the mailbox, each time it reads the mark,
// and learns the revoke there
// (CrlCarriers.tla CopyBound, mutant mark-not-read).
func TestFollowCRLReadsTheMailboxOnAMark(t *testing.T) {
	t.Parallel()
	f := newFleetWith(t, func(f *fleet) { f.copy, f.copyMost = true, 1 })
	var reads atomic.Int32
	ctx, cancel := context.WithCancel(f.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		followCRL(ctx, pushless{copyRelay{f.relay}, &reads}, f.m, 50*time.Millisecond, f.clk.Now, quiet())
	}()
	defer func() { cancel(); <-done }()
	eventually(t, "marks read before the revoke", func() bool { return reads.Load() > 2 })
	cur, _ := f.m.Current()
	changed := f.m.Changed()
	if _, err := orgissuer.RevokeMachines(f.org.dir, []string{"m-web-1"}, f.clk.Now()); err != nil {
		t.Fatal(err)
	}
	f.untilRefused(t, cur, changed, hang, "a mark on the relay's copy did not send the machine to the mailbox")
}

// A machine that asked for certificates without end before its removal:
// the CRL that revokes it still fits the relay's copy, so the revoke
// arrives with the mailbox down (Enrol.tla RenewalsBounded; before, 1500
// renewals made a CRL the copy refused, and the machine stayed admitted).
func TestRevokeFitsTheCopyAfterEndlessRenewals(t *testing.T) {
	t.Parallel()
	f := newFleetWith(t, func(f *fleet) { f.copy = true })
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	keep(t, ctx, f.keeper())
	cur, _ := f.m.Current()
	pair, err := tls.LoadX509KeyPair(filepath.Join(f.dir, orgmachine.CertFile), filepath.Join(f.dir, orgmachine.KeyFile))
	check(t, err)
	f.org.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
		for range 1500 {
			_, k, err := ed25519.GenerateKey(rand.Reader)
			check(t, err)
			csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
			check(t, err)
			if _, err := iss.Renew(orgpki.NewRenewRequest(cur.Raw, pair.PrivateKey.(ed25519.PrivateKey), csr), f.clk.Now()); errors.Is(err, orgpki.ErrRefused) {
				break // the bound; without it the revoke below never arrives
			} else if err != nil {
				t.Fatal(err)
			}
		}
	})
	f.relay.mu.Lock()
	f.relay.down = true
	f.relay.mu.Unlock()
	changed := f.m.Changed()
	if _, err := orgissuer.RevokeMachines(f.org.dir, []string{"m-web-1"}, f.clk.Now()); err != nil {
		t.Fatal(err)
	}
	f.untilRefused(t, cur, changed, hang, "the revoke did not reach the machine by the relay's copy")
}
