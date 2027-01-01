// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
)

// nfltr machines revoke run again on the issuer's machine exited 1 with
// "web-1 is revoked already": not safe to re-run. It is now nothing to do
// (AlreadyRevoked, exit 0 in nfltr machines revoke).
func TestRevokeAgainOnTheIssuerIsNothingToDo(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	h.leaf("web-1")
	if held, err := revokeOrgName(h.env, "web-1", h.clock()); !held || err != nil {
		t.Fatalf("first revoke: %v %v", held, err)
	}
	held, err := revokeOrgName(h.env, "web-1", h.clock())
	var already AlreadyRevoked
	if !held || !errors.As(err, &already) || !strings.HasSuffix(err.Error(), "nothing to do") {
		t.Fatalf("again: held %v, %v; want AlreadyRevoked", held, err)
	}
}

// An issuer's machine that holds no admin's key ends a machine's
// certificate and leaves its entry in the member log: it says so, and who
// removes it. Where the member log no longer names it, nothing is said.
func TestRevokeSaysTheMemberLogStillNamesTheMachine(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	h.leaf("web-1")
	var said bytes.Buffer
	h.env.stderr = &said
	if _, err := revokeOrgName(h.env, "web-1", h.clock()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(said.String(), "the member log still names web-1") || !strings.Contains(said.String(), "nfltr machines revoke web-1 on an admin's machine") {
		t.Fatalf("said %q", said.String())
	}
}

// downRelay is a relay that refuses every connection.
type downRelay struct{ orgenrol.Mailbox }

var errRelayDown = &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}

func (downRelay) Append(context.Context, string, []byte, mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	return mailboxclient.Appended{}, errRelayDown
}

func (downRelay) Pull(context.Context, string, uint64, int, time.Duration) ([]mailboxmsg.Envelope, string, error) {
	return nil, "", errRelayDown
}

// With the relay down, nfltr machines add on a member machine blamed the
// organisation's issuer after asking it 3 times over 2 minutes, naming no
// command. It now says the relay is not running, names nfltr status, at
// the first refused connection.
func TestMachinesAddRelayDownNamesTheRelay(t *testing.T) {
	h, _ := adminElsewhere(t, false)
	h.env.issuerWait = 30 * time.Second
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return downRelay{}, nil }
	start := stalltest.Start(t)
	_, _, err := mintLoginBundle(h.env, "web-2", "all", h.clock())
	if err == nil || !strings.Contains(err.Error(), "is not running") || !strings.Contains(err.Error(), "nfltr status") || strings.Contains(err.Error(), "issuer is unreachable") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("relay down: %v", err)
	}
	if d := start.Ran(); d > 5*time.Second {
		t.Fatalf("relay down: asked for %s, want the first refusal to end it", d)
	}
}

// statusBox is memBox with the relay's status copy; held, a put waits in
// pending until release (the issuer's put not taken yet).
type statusBox struct {
	*memBox
	smu             sync.Mutex
	held            bool
	status, pending []byte
}

func (b *statusBox) PutOrgStatus(_ context.Context, _ string, msg []byte) error {
	b.smu.Lock()
	defer b.smu.Unlock()
	if b.held {
		b.pending = msg
	} else {
		b.status = msg
	}
	return nil
}

func (b *statusBox) hold(on bool) {
	b.smu.Lock()
	defer b.smu.Unlock()
	if b.held = on; !on && b.pending != nil {
		b.status, b.pending = b.pending, nil
	}
}

func (b *statusBox) OrgStatus(context.Context, string) ([]byte, error) {
	b.smu.Lock()
	defer b.smu.Unlock()
	return b.status, nil
}

// A revoke on an admin's machine where the issuer is not:
// the relay refuses the name only once it holds the
// issuer's status listing it revoked, so the revoke waits for that, and
// says so when the wait ends first (no "done" while the relay may still
// accept the certificate).
func TestAwaitRevokedWaitsForTheRelaysStatus(t *testing.T) {
	h, far := adminElsewhere(t, false)
	box := &statusBox{memBox: newMemBox()}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	serveIssuer(t, h, box, far)
	waitPublished(t, h, "web-1", true)
	waitFor(t, "the relay holds a status", func() bool { _, err := readMember(t.Context(), h.env); return err == nil })
	box.hold(true)
	if held, err := revokeOrgName(h.env, "web-1", h.clock()); !held || err != nil {
		t.Fatalf("revoke: held %v, %v", held, err)
	}
	if err := awaitRevoked(h.env, "web-1", 300*time.Millisecond); err == nil || !strings.Contains(err.Error(), "does not list web-1 revoked yet") {
		t.Fatalf("the issuer's new status not on the relay: %v", err)
	}
	waitFor(t, "the issuer puts its new status", func() bool { box.smu.Lock(); defer box.smu.Unlock(); return box.pending != nil })
	box.hold(false)
	if err := awaitRevoked(h.env, "web-1", 30*time.Second); err != nil {
		t.Fatalf("the issuer's put taken: %v", err)
	}
}

// putRefused is a relay that answers every status put with err.
type putRefused struct {
	*memBox
	err error
}

func (b putRefused) PutOrgStatus(context.Context, string, []byte) error { return b.err }

// A second organisation in a relay account that holds another one's
// status (moat row 21: the vendor's issuer in the customer's account):
// the relay keeps one organisation's status per account, so it never
// keeps this one's, and a re-run of nfltr machines revoke cannot change
// that. publishStatus says so (OtherOrgOnRelay), apart from a put that
// failed and may pass again.
func TestPublishStatusOtherOrganisationOnTheAccount(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	other := &mailboxclient.Error{HTTPStatus: 409, Message: "this account has organisation o-cust: one organisation per account; use another account for a second"}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return putRefused{newMemBox(), other}, nil }
	held, err := publishStatus(h.env, h.clock())
	var oo OtherOrgOnRelay
	if !held || !errors.As(err, &oo) || !strings.Contains(err.Error(), "o-cust") {
		t.Fatalf("other organisation: held %v, %v; want OtherOrgOnRelay", held, err)
	}
	defer func(w time.Duration) { statusPutWait = w }(statusPutWait)
	statusPutWait = 300 * time.Millisecond // the 503 below is put again until then
	for _, e := range []error{
		&mailboxclient.Error{HTTPStatus: 503, Message: "the relay kept the status but did not apply it, so it may still accept a revoked machine: put it again"},
		&mailboxclient.Error{HTTPStatus: 409, Message: "this organisation is another account's"},
		errors.New("connection refused"),
	} {
		h.env.mailbox = func() (orgenrol.Mailbox, error) { return putRefused{newMemBox(), e}, nil }
		if held, err := publishStatus(h.env, h.clock()); !held || err == nil || errors.As(err, &oo) {
			t.Fatalf("%v: held %v, %v; want a plain error", e, held, err)
		}
	}
	// The organisation bound to another account than this machine's: a put again from here never passes; it names the
	// move of the issuer into the bound account, after which it does.
	h.env.mailbox = func() (orgenrol.Mailbox, error) {
		return putRefused{newMemBox(), &mailboxclient.Error{HTTPStatus: 409, Message: "this organisation is another account's"}}, nil
	}
	if _, err := publishStatus(h.env, h.clock()); err == nil || !strings.Contains(err.Error(), "nfltr org move receive") || !strings.Contains(err.Error(), "nfltr org move send") {
		t.Fatalf("another account's organisation: %v; want the move named", err)
	}
}

// A revoke on a member machine of a second organisation in a relay
// account that holds another (made before nfltr org init refused it): the relay never keeps this organisation's status for the
// account, so waiting for it and "run again" can never pass. awaitRevoked
// says so at once (OtherOrgOnRelay); the account's own organisation waits.
func TestAwaitRevokedOtherOrganisationOnTheAccount(t *testing.T) {
	h, _ := adminElsewhere(t, false)
	v, err := readSelf(h.env)
	if err != nil {
		t.Fatal(err)
	}
	bound := "o-cust"
	h.env.relay = func() (relayAPI, error) {
		return relayFunc(func(_, _ string, out any) error {
			b, _ := json.Marshal(map[string]string{"account": "admin", "org_id": bound})
			return json.Unmarshal(b, out)
		}), nil
	}
	start := stalltest.Start(t)
	err = awaitRevoked(h.env, "web-1", 30*time.Second)
	var oo OtherOrgOnRelay
	if !errors.As(err, &oo) || !strings.Contains(err.Error(), "o-cust") || start.Ran() > 5*time.Second {
		t.Fatalf("other organisation on the account: %v after %s; want OtherOrgOnRelay at once", err, start.Ran())
	}
	bound = v.pins.OrgID
	if err := awaitRevoked(h.env, "web-1", 300*time.Millisecond); err == nil || errors.As(err, &oo) {
		t.Fatalf("the account's own organisation: %v; want the wait's error", err)
	}
}

// putCut is a relay that cuts its first cuts status puts with a 502, 503
// or 504 (draining, restarting) and takes the next.
type putCut struct {
	*statusBox
	cuts *atomic.Int32
}

func (b putCut) PutOrgStatus(ctx context.Context, org string, msg []byte) error {
	if b.cuts.Add(-1) >= 0 {
		return &mailboxclient.Error{HTTPStatus: 502 + int(b.cuts.Load()%3), Message: "draining"}
	}
	return b.statusBox.PutOrgStatus(ctx, org, msg)
}

// A status put a draining relay cuts (502, 503, 504) is put again, as the
// issuer's own puts are (relay orgenrol.Resending): the one-shot post of
// nfltr machines revoke does not fail on a relay restart.
func TestPublishStatusPutsAgainACutPut(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	box := putCut{&statusBox{memBox: newMemBox()}, new(atomic.Int32)}
	box.cuts.Store(3)
	// The resend is the test, not its bound, which a stall can use up.
	defer func(w time.Duration) { statusPutWait = w }(statusPutWait)
	statusPutWait = time.Minute
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	if held, err := publishStatus(h.env, h.clock()); !held || err != nil {
		t.Fatalf("three cut puts, then taken: held %v, %v", held, err)
	}
	if box.status == nil {
		t.Fatal("the relay holds no status after the put taken")
	}
}

// A revoke of the machine that holds the issuer, from any other machine of
// the organisation, is refused by the status the issuer signs, by the
// machine's name or its relay machine id, and names moving the issuer
// first; another machine's revoke is not, nor one it cannot tell of.
func TestRevokeOfTheIssuersMachineIsRefused(t *testing.T) {
	//serial: adminElsewhere changes the working directory (t.Chdir)
	h, far := adminElsewhere(t, false)
	box := &statusBox{memBox: newMemBox()}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	if err := checkRevoke(h.env, "m-far", "far"); err == nil || errors.As(err, new(HoldsIssuer)) {
		t.Fatalf("the relay holds no status: %v; want an error that is no refusal", err)
	}
	// far is the issuer's machine: its own certificates name it.
	if err := os.MkdirAll(filepath.Join(far, "machine"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(far, "machine", orgid.CertFile), selfSigned(t, "far"), 0o600); err != nil {
		t.Fatal(err)
	}
	saved := machinecert.Saved{MachineID: "m-far", Name: "far", Chain: string(selfSigned(t, "far"))}
	if err := saved.Store(filepath.Dir(far)); err != nil {
		t.Fatal(err)
	}
	serveIssuer(t, h, box, far)
	waitFor(t, "the relay holds a status", func() bool { _, err := readMember(t.Context(), h.env); return err == nil })
	for _, c := range []struct{ id, name string }{{"m-far", "renamed"}, {"", "far"}} {
		err := checkRevoke(h.env, c.id, c.name)
		if !errors.As(err, new(HoldsIssuer)) || !strings.Contains(err.Error(), "nfltr org move receive") || !strings.Contains(err.Error(), "nothing was revoked") {
			t.Fatalf("revoke of the issuer's machine %+v: %v, want a refusal naming nfltr org move", c, err)
		}
	}
	if err := checkRevoke(h.env, "m-web", "web-1"); err != nil {
		t.Fatalf("revoke of another machine: %v", err)
	}
}

// selfSigned is a certificate of name, PEM.
func selfSigned(t *testing.T, name string) []byte {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
