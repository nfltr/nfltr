// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/client/orgid"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/relay/client/machinecred"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// appends records the mailboxes appended to; every pull is empty.
type appends struct {
	mu    sync.Mutex
	boxes map[string]bool
}

func (a *appends) Append(_ context.Context, box string, _ []byte, _ mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.boxes[box] = true
	return mailboxclient.Appended{Seq: 1}, nil
}

func (a *appends) Pull(ctx context.Context, _ string, _ uint64, _ int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	select {
	case <-ctx.Done():
	case <-time.After(wait):
	}
	return nil, "", nil
}

func (a *appends) Ack(context.Context, string, uint64) error { return nil }

func (a *appends) has(box string) bool { a.mu.Lock(); defer a.mu.Unlock(); return a.boxes[box] }

// nfltr up on the issuer's machine serves the issuer (ServeOrgIssuer):
// it signs and publishes the CRL and the root, as the foreground issuer did,
// so the CRL does not lapse while nfltr up (nfltr daemon) runs.
func TestUpServesTheOrgIssuer(t *testing.T) {
	conf := t.TempDir()
	t.Setenv("NFLTR_CONFIG", filepath.Join(conf, "config.yaml"))
	dir := OrgIssuerDir()
	id := writeOrg(t, dir)
	mb := &appends{boxes: map[string]bool{}}
	runIssuerNode(t, dir, mb, issuerRetry)
	published(t, mb, id)
	if _, err := os.Stat(filepath.Join(dir, orgissuer.CRLFile)); err != nil {
		t.Fatalf("no CRL signed: %v", err)
	}
}

// nfltr up says when it serves the issuer, as the foreground issuer once did: an
// issuer-only nfltr up is how a container serves its organisation.
func TestUpLogsServingTheOrgIssuer(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))
	dir := OrgIssuerDir()
	writeOrg(t, dir)
	var log syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		serveOrgIssuer(ctx, dir, &appends{boxes: map[string]bool{}}, slog.New(slog.NewTextHandler(&log, nil)), issuerRetry)
	})
	t.Cleanup(func() { cancel(); wg.Wait() })
	for deadline := stalltest.NewDeadline(10 * time.Second); !strings.Contains(log.String(), "serving enrolments"); time.Sleep(10 * time.Millisecond) {
		if deadline.Passed() {
			t.Fatalf("no serving line: %q", log.String())
		}
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *syncBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

// An organisation that arrives while nfltr up runs (nfltr org move
// receive) is served without a restart.
func TestUpServesAnOrganisationThatArrives(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "org")
	mb := &appends{boxes: map[string]bool{}}
	runIssuerNode(t, dir, mb, 20*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	published(t, mb, writeOrg(t, dir))
}

// runIssuerNode serves dir as nfltr up does (serveOrgIssuer) until the
// test ends; its cleanup returns once the service did, before the TempDir
// holding dir is removed.
func runIssuerNode(t *testing.T, dir string, mb orgenrol.Mailbox, retry time.Duration) {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { serveOrgIssuer(ctx, dir, mb, slog.New(slog.NewTextHandler(io.Discard, nil)), retry) })
	t.Cleanup(func() { cancel(); wg.Wait() })
}

// published waits for the node to publish organisation id's CRL and root.
func published(t *testing.T, mb *appends, id string) {
	t.Helper()
	deadline := stalltest.NewDeadline(10 * time.Second)
	for !mb.has(orgid.CRLMailbox(id)) || !mb.has(orgpki.RootMailbox(id)) {
		if deadline.Passed() {
			t.Fatalf("the node published its CRL: %v, its root: %v; want both", mb.has(orgid.CRLMailbox(id)), mb.has(orgpki.RootMailbox(id)))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// writeOrg makes an organisation's issuer directory dir, as nfltr org init
// does; it returns the organisation's id.
func writeOrg(t *testing.T, dir string) string {
	t.Helper()
	now := time.Now()
	rk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	id, err := orgpki.OrgID(rk.Public())
	must(t, err)
	root, err := orgpki.NewRoot(rk, id, now)
	must(t, err)
	_, recKey, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	rec, err := orgpki.NewRecovery(recKey, id, now)
	must(t, err)
	ipub, ikey, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	ic, err := orgpki.CertifyIssuer(root, rk, ipub, []string{"web"}, now)
	must(t, err)
	lines, err := orgpki.Genesis(root, rec, "test", orgpki.RootFile, ic, now)
	must(t, err)
	must(t, os.MkdirAll(dir, 0o700)) // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
	must(t, orgissuer.WriteKey(filepath.Join(dir, orgissuer.IssuerKeyFile), orgissuer.PEMIssuer, ikey, true))
	must(t, os.WriteFile(filepath.Join(dir, orgissuer.LogFile), append(bytes.Join(lines, []byte("\n")), '\n'), 0o600))
	return id
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// TestOrgRelayTakesHTTPServerAddr: a machine given its relay's HTTPS
// address as HTTP_SERVER_ADDR, as nfltr up and dial take it, reaches its
// organisation's mailboxes on its certificate, so the issuer, join
// and the renewal and CRL of nfltr up never go to the wrong port; a machine
// holding no certificate for the relay is refused naming enrolment.
func TestOrgRelayTakesHTTPServerAddr(t *testing.T) {
	t.Setenv("NFLTR_SERVER", "relay.example:8443")
	t.Setenv("NFLTR_PROXY_URL", "")
	t.Setenv("HTTP_SERVER_ADDR", "https://relay.example:8444")
	t.Setenv("RPC_TLS", "true")
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
	if _, err := OrgRelay(""); err == nil || !strings.Contains(err.Error(), "nfltr login") {
		t.Fatalf("no certificate: %v, want a refusal naming enrolment", err)
	}
	machinetest.Enrolled(t, "relay.example")
	if _, err := OrgRelay(""); err != nil {
		t.Fatalf("OrgRelay: %v", err)
	}
	// nfltr up passes its --server; the relay's HTTPS address still comes
	// from HTTP_SERVER_ADDR, not port 443 of the gRPC host.
	if mb, err := OrgRelay("relay.example:8443"); err != nil || mb.ProxyURL != "https://relay.example:8444" {
		t.Fatalf("OrgRelay(server) = %+v, %v; want HTTP_SERVER_ADDR's base", mb, err)
	}
}

// The issuer's account resolution: a name the account has not is none (not
// refused), any other failure is an error (the request is read again),
// never "none".
func TestAccountMachine(t *testing.T) {
	ctx := context.Background()
	none := accountMachine(func(context.Context, string) (string, error) {
		return "", fmt.Errorf("machine %q: %w", "x", machinecred.ErrNoMachine)
	})
	if id, err := none(ctx, "x"); id != "" || err != nil {
		t.Errorf("no machine: %q, %v", id, err)
	}
	down := accountMachine(func(context.Context, string) (string, error) { return "", errors.New("HTTP 503") })
	if _, err := down(ctx, "x"); err == nil {
		t.Error("a failed lookup was taken as no machine")
	}
}

// An organisation machine runs only under the key of the account machine
// of its organisation name (the strict rule): another
// machine's key, or a name the account has not, is refused naming the
// organisation name, the key's machine and the fix; a failed lookup is an
// error too, never a pass.
func TestCheckOrgName(t *testing.T) {
	const self, other = "m-aaaaaaaaaaaaaaaaaaaaaaaaaa", "m-bbbbbbbbbbbbbbbbbbbbbbbbbb"
	account := func(_ context.Context, name string) (string, error) {
		switch name {
		case "":
			return self, nil
		case "web-1":
			return self, nil
		case "web-2":
			return other, nil
		}
		return "", fmt.Errorf("machine %q: %w", name, machinecred.ErrNoMachine)
	}
	ctx := context.Background()
	if _, err := CheckOrgName(ctx, "web-1", account); err != nil {
		t.Fatalf("its own name: %v", err)
	}
	fix := map[string]string{"web-2": "its own certificate", "lab-1": "nfltr machines rename " + self + " lab-1"} // the second: a machine that joined by an invite
	for name, want := range map[string]string{"web-2": other, "lab-1": "no machine named lab-1"} {
		_, err := CheckOrgName(ctx, name, account)
		if err == nil {
			t.Fatalf("%s under %s's key: not refused", name, self)
		}
		for _, s := range []string{name, self, want, fix[name]} {
			if !strings.Contains(err.Error(), s) {
				t.Errorf("%s: %q does not name %q", name, err, s)
			}
		}
	}
	down := func(context.Context, string) (string, error) { return "", errors.New("HTTP 503") }
	if _, err := CheckOrgName(ctx, "web-1", down); err == nil {
		t.Error("a failed lookup passed")
	}
}

// ServeOrgIssuer's stop returns once its service did: nothing of it
// writes the issuer's directory after nfltr up returned.
func TestServeOrgIssuerStopJoinsTheService(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))
	id := writeOrg(t, OrgIssuerDir())
	mb := &appends{boxes: map[string]bool{}}
	stop := ServeOrgIssuer(context.Background(), mb, slog.New(slog.NewTextHandler(io.Discard, nil)))
	published(t, mb, id)
	stop()
}

// nfltr up on the root's machine of a hosted organisation re-dates its
// version (KeepRedated): here one past its horizon,
// which it says it does not re-date, naming nfltr org delegate.
func TestUpRunsTheHostedRedate(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))
	dir := OrgIssuerDir()
	writeOrg(t, dir)
	if _, err := RedateKey(filepath.Join(dir, orgissuer.RedateKeyFile)); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	body, err := json.Marshal(orghosted.Delegation{Number: 1, End: past, Horizon: past})
	must(t, err)
	sd, err := json.Marshal(orghosted.SignedDelegation{Body: body})
	must(t, err)
	must(t, os.WriteFile(filepath.Join(dir, orgissuer.VersionFile), sd, 0o600))
	var log syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	stop := ServeOrgIssuer(ctx, hostedAppends{&appends{boxes: map[string]bool{}}}, slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { cancel(); stop() })
	for deadline := stalltest.NewDeadline(10 * time.Second); !strings.Contains(log.String(), "past its horizon"); time.Sleep(10 * time.Millisecond) {
		if deadline.Passed() {
			t.Fatalf("no re-date line: %q", log.String())
		}
	}
	if !strings.Contains(log.String(), "nfltr org delegate on this machine") {
		t.Fatalf("the line names no command: %q", log.String())
	}
}

// hostedAppends is appends with a hosted signer.
type hostedAppends struct{ *appends }

func (hostedAppends) OrgHostedDelegate(context.Context, string) (ed25519.PublicKey, error) {
	return nil, errors.New("none")
}

func (hostedAppends) PutOrgHostedVersion(context.Context, string, []byte) error { return nil }

// nfltr up on a machine with no organisation issuer (a member's) runs the
// re-date too: it makes no issuer directory there.
func TestUpRedateMakesNoIssuerDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "org")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	KeepRedated(ctx, dir, hostedAppends{&appends{boxes: map[string]bool{}}}, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Now, time.Hour)
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the re-date made %s: %v", dir, err)
	}
}
