// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/machinecred"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// memRelay is the relay's mailboxes in memory; each view stamps its
// appends with the relay machine id the relay would assert as sender.
type memRelay struct {
	mu    sync.Mutex
	boxes map[string][]mailboxmsg.Envelope
	seq   uint64
	wake  chan struct{}
}

type relayView struct {
	r      *memRelay
	sender string
}

func (v relayView) Append(_ context.Context, box string, p []byte, o mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	r := v.r
	r.mu.Lock()
	defer r.mu.Unlock()
	if o.ReplaceKey != "" {
		r.boxes[box] = slices.DeleteFunc(r.boxes[box], func(e mailboxmsg.Envelope) bool { return e.ReplaceKey == o.ReplaceKey })
	}
	r.seq++
	r.boxes[box] = append(r.boxes[box], mailboxmsg.Envelope{Seq: r.seq, ReplaceKey: o.ReplaceKey, Sender: v.sender, Payload: p})
	close(r.wake)
	r.wake = make(chan struct{})
	return mailboxclient.Appended{Seq: r.seq}, nil
}

func (v relayView) Pull(ctx context.Context, box string, after uint64, _ int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	r := v.r
	t := time.NewTimer(wait)
	defer t.Stop()
	for {
		r.mu.Lock()
		var out []mailboxmsg.Envelope
		for _, e := range r.boxes[box] {
			if e.Seq > after {
				out = append(out, e)
			}
		}
		wake := r.wake
		r.mu.Unlock()
		if len(out) > 0 {
			return out, "owner", nil
		}
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-t.C:
			return nil, "owner", nil
		case <-wake:
		}
	}
}

func (v relayView) Ack(_ context.Context, box string, through uint64) error {
	v.r.mu.Lock()
	defer v.r.mu.Unlock()
	v.r.boxes[box] = slices.DeleteFunc(v.r.boxes[box], func(e mailboxmsg.Envelope) bool { return e.Seq <= through })
	return nil
}

// A machine enrolled with the relay again under the same name in the same
// account (nfltr login: a new relay machine id) keeps its
// organisation membership with no command: the keeper nfltr up and nfltr
// serve run moves its name to the new id (a follow-up), no rebind token.
func TestKeepOrgMachineFollowsAReEnrolment(t *testing.T) { followReEnrolment(t) }

// followReEnrolment enrols web-1 under oldID, enrols the machine with the
// relay again (newID) and waits until its keeper moved the name there.
func followReEnrolment(t *testing.T) {
	t.Helper()
	const oldID, newID = "m-oooooooooooooooooooooooooo", "m-nnnnnnnnnnnnnnnnnnnnnnnnnn"
	conf := t.TempDir()
	t.Setenv("NFLTR_CONFIG", filepath.Join(conf, "config.yaml"))
	dir := OrgIssuerDir()
	writeOrg(t, dir)
	s, err := orgissuer.Lock(dir)
	must(t, err)
	iss, err := s.Open()
	must(t, err)
	tok, err := iss.MakeToken("web-1", []string{"web"}, oldID, time.Hour, time.Now())
	s.Unlock()
	must(t, err)

	var mu sync.Mutex
	account := map[string]string{"web-1": oldID} // the issuer's relay account by name
	machineOf := func(_ context.Context, name string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		return account[name], nil
	}
	relay := &memRelay{boxes: map[string][]mailboxmsg.Envelope{}, wake: make(chan struct{})}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := orgenrol.Service{Mailbox: relayView{r: relay, sender: "m-issuerissuerissuerissuer"}, Dir: dir, Logger: logger, MachineOf: machineOf}
	serveIssuer(t, svc)
	mdir := orgmachine.Dir(conf)
	pins := orgenrol.Pins{Root: orgid.Fingerprint(iss.Root()), Recovery: orgid.Fingerprint(iss.Recovery())}
	if _, err := orgenrol.Join(t.Context(), relayView{r: relay, sender: oldID}, mdir, pins, tok, time.Minute, time.Now); err != nil {
		t.Fatalf("join: %v", err)
	}

	// nfltr login again: the account's web-1 is newID now.
	mu.Lock()
	account["web-1"] = newID
	mu.Unlock()
	m, err := orgmachine.Open(mdir)
	must(t, err)
	resolve := func(ctx context.Context, name string) (string, error) {
		if name == "" {
			return newID, nil
		}
		return machineOf(ctx, name)
	}
	stop, err := keepOrgMachine(t.Context(), relayView{r: relay, sender: newID}, m, resolve, false, logger)
	if err != nil {
		t.Fatalf("keepOrgMachine: %v", err)
	}
	t.Cleanup(stop) // before the TempDir's removal: the keeper writes conf
	deadline := stalltest.NewDeadline(10 * time.Second)
	for {
		_, _ = m.Reload(time.Now())
		cur, _ := m.Current()
		if orgid.MachineID(cur) == newID {
			if cur.Subject.CommonName != "web-1" || !slices.Equal(cur.Subject.OrganizationalUnit, []string{"web"}) {
				t.Fatalf("moved as %q in %q, want web-1 in [web]", cur.Subject.CommonName, cur.Subject.OrganizationalUnit)
			}
			return
		}
		if deadline.Passed() {
			t.Fatalf("the name stayed on %s: the keeper did not follow the re-enrolment to %s", orgid.MachineID(cur), newID)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// serveIssuer runs svc until the test ends; its cleanup returns once
// svc.Run did, before the TempDir holding svc.Dir is removed.
func serveIssuer(t *testing.T, svc orgenrol.Service) {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { _ = svc.Run(ctx) })
	t.Cleanup(func() { cancel(); wg.Wait() })
}

// stopWatch is a Mailbox whose calls take a while to return once their
// context ended (a relay request in flight), counting the calls in flight.
type stopWatch struct {
	orgenrol.Mailbox
	inFlight atomic.Int64
}

func (w *stopWatch) Pull(ctx context.Context, box string, after uint64, limit int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	w.inFlight.Add(1)
	defer w.inFlight.Add(-1)
	envs, owner, err := w.Mailbox.Pull(ctx, box, after, limit, wait)
	if ctx.Err() != nil {
		time.Sleep(50 * time.Millisecond) // the in-flight request's return
	}
	return envs, owner, err
}

// After the keeper's stop returned, nothing of the keeper runs: no
// mailbox call is in flight and the machine's directory is written no
// more (a process that stopped, or a test whose TempDir is removed, saw
// a keeper still writing: "directory not empty").
func TestKeepOrgMachineStopJoinsTheKeeper(t *testing.T) {
	conf := t.TempDir()
	t.Setenv("NFLTR_CONFIG", filepath.Join(conf, "config.yaml"))
	dir := OrgIssuerDir()
	writeOrg(t, dir)
	s, err := orgissuer.Lock(dir)
	must(t, err)
	iss, err := s.Open()
	must(t, err)
	const id = "m-oooooooooooooooooooooooooo"
	tok, err := iss.MakeToken("web-1", []string{"web"}, id, time.Hour, time.Now())
	s.Unlock()
	must(t, err)
	relay := &memRelay{boxes: map[string][]mailboxmsg.Envelope{}, wake: make(chan struct{})}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	serveIssuer(t, orgenrol.Service{Mailbox: relayView{r: relay, sender: "m-issuerissuerissuerissuer"}, Dir: dir, Logger: logger})
	mdir := orgmachine.Dir(conf)
	pins := orgenrol.Pins{Root: orgid.Fingerprint(iss.Root()), Recovery: orgid.Fingerprint(iss.Recovery())}
	if _, err := orgenrol.Join(t.Context(), relayView{r: relay, sender: id}, mdir, pins, tok, time.Minute, time.Now); err != nil {
		t.Fatalf("join: %v", err)
	}
	m, err := orgmachine.Open(mdir)
	must(t, err)
	mb := &stopWatch{Mailbox: relayView{r: relay, sender: id}}
	stop, err := keepOrgMachine(t.Context(), mb, m, nil, false, logger)
	must(t, err)
	for mb.inFlight.Load() == 0 { // the keeper follows the CRL and the root
		time.Sleep(time.Millisecond)
	}
	stop()
	if n := mb.inFlight.Load(); n != 0 {
		t.Fatalf("stop returned with %d keeper calls in flight: the keeper outlives its stop", n)
	}
}

// A machine that was off holds the newest list of what is revoked once
// keepOrgMachine returned, so before its caller serves anything (relay
// orgenrol.CatchUp); before, its keeper read it beside the first sessions.
//
// serial: NFLTR_CONFIG is the process's
func TestKeepOrgMachineReadsTheListBeforeServing(t *testing.T) {
	//serial: sets NFLTR_CONFIG (t.Setenv)
	conf := t.TempDir()
	t.Setenv("NFLTR_CONFIG", filepath.Join(conf, "config.yaml"))
	dir := OrgIssuerDir()
	writeOrg(t, dir)
	s, err := orgissuer.Lock(dir)
	must(t, err)
	iss, err := s.Open()
	must(t, err)
	const id = "m-oooooooooooooooooooooooooo"
	tok, err := iss.MakeToken("web-1", []string{"web"}, id, time.Hour, time.Now())
	s.Unlock()
	must(t, err)
	relay := &memRelay{boxes: map[string][]mailboxmsg.Envelope{}, wake: make(chan struct{})}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	serveIssuer(t, orgenrol.Service{Mailbox: relayView{r: relay, sender: "m-issuerissuerissuerissuer"}, Dir: dir, Logger: logger})
	mdir := orgmachine.Dir(conf)
	pins := orgenrol.Pins{Root: orgid.Fingerprint(iss.Root()), Recovery: orgid.Fingerprint(iss.Recovery())}
	view := relayView{r: relay, sender: id}
	if _, err := orgenrol.Join(t.Context(), view, mdir, pins, tok, time.Minute, time.Now); err != nil {
		t.Fatalf("join: %v", err)
	}
	m, err := orgmachine.Open(mdir) // and off, while web-1's access is revoked
	must(t, err)
	box := orgid.CRLMailbox(iss.OrgID())
	envs, _, err := view.Pull(t.Context(), box, 0, 0, time.Minute)
	must(t, err)
	_, err = orgissuer.RevokeMachines(dir, []string{id}, time.Now())
	must(t, err)
	envs, _, err = view.Pull(t.Context(), box, envs[len(envs)-1].Seq, 0, time.Minute)
	must(t, err)
	var published orgid.CRLMessage
	must(t, json.Unmarshal(envs[len(envs)-1].Payload, &published))

	stop, err := keepOrgMachine(t.Context(), view, m, nil, false, logger)
	must(t, err)
	t.Cleanup(stop)
	if held, err := os.ReadFile(filepath.Join(mdir, orgid.CRLFile)); err != nil || !bytes.Equal(crlDER(held), published.CRL) {
		t.Fatalf("the machine serves by an older list than the relay holds (%v)", err)
	}
}

// crlDER is a CRL file's DER, whichever of the two forms it has.
func crlDER(b []byte) []byte {
	if p, _ := pem.Decode(b); p != nil {
		return p.Bytes
	}
	return b
}

// A machine whose organisation name is not its relay account machine's
// (CheckOrgName) is refused by a keeper of a process that serves
// (nfltr up exits 1), but a renew-only one (it serves nothing: its name
// routes nothing) warns and keeps the certificate renewed.
func TestKeepOrgMachineNameMismatchWarnsWhenServingNothing(t *testing.T) {
	conf := t.TempDir()
	t.Setenv("NFLTR_CONFIG", filepath.Join(conf, "config.yaml"))
	dir := OrgIssuerDir()
	writeOrg(t, dir)
	s, err := orgissuer.Lock(dir)
	must(t, err)
	iss, err := s.Open()
	must(t, err)
	const id = "m-oooooooooooooooooooooooooo"
	tok, err := iss.MakeToken("web-1", []string{"web"}, id, time.Hour, time.Now())
	s.Unlock()
	must(t, err)
	relay := &memRelay{boxes: map[string][]mailboxmsg.Envelope{}, wake: make(chan struct{})}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	serveIssuer(t, orgenrol.Service{Mailbox: relayView{r: relay, sender: "m-issuerissuerissuerissuer"}, Dir: dir, Logger: logger})
	mdir := orgmachine.Dir(conf)
	pins := orgenrol.Pins{Root: orgid.Fingerprint(iss.Root()), Recovery: orgid.Fingerprint(iss.Recovery())}
	if _, err := orgenrol.Join(t.Context(), relayView{r: relay, sender: id}, mdir, pins, tok, time.Minute, time.Now); err != nil {
		t.Fatalf("join: %v", err)
	}
	m, err := orgmachine.Open(mdir)
	must(t, err)
	// The relay account: this machine is web-1-exp, and has no web-1.
	resolve := func(_ context.Context, name string) (string, error) {
		if name == "" || name == "web-1-exp" {
			return id, nil
		}
		return "", machinecred.ErrNoMachine
	}
	if _, err := keepOrgMachine(t.Context(), relayView{r: relay, sender: id}, m, resolve, false, logger); err == nil {
		t.Fatal("a serving process's keeper ran under a name its relay account has not")
	}
	var log strings.Builder
	stop, err := keepOrgMachine(t.Context(), relayView{r: relay, sender: id}, m, resolve, true, slog.New(slog.NewTextHandler(&log, nil)))
	if err != nil {
		t.Fatalf("a renew-only keeper refused: %v", err)
	}
	stop()
	if !strings.Contains(log.String(), "account has no machine named web-1") {
		t.Fatalf("no warning of the mismatch: %s", log.String())
	}
}
