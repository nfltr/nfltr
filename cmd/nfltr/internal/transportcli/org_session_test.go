// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// A client session's mode is this machine's own: plain on purpose
// (--plain), or not enrolled (no organisation directory); else
// organisation mode, and an enrolment that exists but cannot be read
// refuses the session, never plain (relay spec/proverif/e2ee_tcp.pv mutant
// downgrade-plain).
func TestClientE2EEMode(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	d := t.TempDir()
	enrolled, broken, missing := filepath.Join(d, "web"), filepath.Join(d, "broken"), filepath.Join(d, "none")
	o.Enrol(t, enrolled, "web", now, "db")
	if err := os.MkdirAll(broken, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(d, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		plain   bool
		dir     string
		on, err bool
	}{
		{"enrolled", false, enrolled, true, false},
		{"enrolled, --plain", true, enrolled, false, false},
		{"not enrolled", false, missing, false, false},
		{"enrolment unreadable", false, broken, false, true},
		{"enrolment unreadable, --plain", true, broken, false, false},
		{"organisation directory unreadable", false, filepath.Join(file, "org"), false, true},
	} {
		var id *orgid.Identity
		var err error
		if !tc.plain {
			id, err = clientOrg(tc.dir, func() (*orgid.Identity, error) { return orgid.Load(tc.dir) })
		}
		if (id != nil) != tc.on || (err != nil) != tc.err {
			t.Errorf("%s: on %v, %v; want on %v, error %v", tc.name, id != nil, err, tc.on, tc.err)
		}
	}
	// Read beside the open (ClientOrgLoader): an enrolment
	// that cannot be read is still organisation mode, its read failing the
	// session.
	l, err := clientOrgLoader(broken, func() (*orgid.Identity, error) { return orgid.Load(broken) })
	if l == nil || err != nil {
		t.Fatalf("enrolment unreadable, read later: loader %v, %v; want organisation mode", l != nil, err)
	}
	if _, err := l(); err == nil {
		t.Fatal("enrolment unreadable, read later: read")
	}
}

// A process that follows neither the CRL push nor a Keeper takes a
// revocation written into its organisation directory at the file's change
// notice, not at its next reread (watchOrg; the backstop here is an hour,
// so a reread poll alone fails).
func TestWatchOrgTakesARevocationAtItsChangeNotice(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	d := t.TempDir()
	web, db := filepath.Join(d, "web"), filepath.Join(d, "db")
	o.Enrol(t, web, "web", now, "web")
	o.Enrol(t, db, "db", now, "db")
	id, err := orgid.Load(web)
	if err != nil {
		t.Fatal(err)
	}
	// The watch ends before TempDir's cleanup: a reload it ran after the
	// return wrote marks.json (orgid.KeepMarks) under web: "directory not
	// empty", 2 in 200 runs at GOMAXPROCS=1.
	stop, done := make(chan struct{}), make(chan struct{})
	defer func() { close(stop); <-done }()
	go func() { defer close(done); watchOrg(web, id.Reload, time.Hour, stop) }()
	changed := id.Changed()
	o.Revoke(t, "db", now)
	deadline := stalltest.After(5 * time.Second)
	for {
		select {
		case <-changed:
			return
		case <-time.After(250 * time.Millisecond):
			o.PublishCRL(t, now) // written again: the first may precede the watch
		case <-deadline:
			t.Fatal("the revocation's CRL was not taken within 5 s of its write (backstop 1 h): no change notice")
		}
	}
}

// The organisation follower of a process's client sessions (the CRL push,
// the file watch) runs while a session holds it, once however many do; the
// last holder's stop, or its context's end, ends it, and stop returns only
// once it has returned (it ran on context.Background() for
// the process's life, following its relay after every session ended).
func TestOrgFollowerEndsWithItsLastSession(t *testing.T) {
	var f orgFollower
	var runs atomic.Int32
	started := make(chan chan struct{}, 1)
	run := func(ctx context.Context) {
		runs.Add(1)
		ended := make(chan struct{})
		started <- ended
		<-ctx.Done()
		time.Sleep(20 * time.Millisecond) // a last write after the end
		close(ended)
	}
	isClosed := func(c chan struct{}) bool {
		select {
		case <-c:
			return true
		default:
			return false
		}
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	stop1 := f.hold(ctx1, run, nil)
	ended := <-started
	stop2 := f.hold(context.Background(), run, nil)
	cancel1() // one session ends: the other still holds the follower
	stop1()
	if isClosed(ended) {
		t.Fatal("the follower ended while a session still held it")
	}
	stop2()
	if !isClosed(ended) {
		t.Fatal("the last stop returned before the follower did")
	}
	if n := runs.Load(); n != 1 {
		t.Fatalf("%d followers for two holders, want 1", n)
	}

	// A session whose context ends without a stop releases it too; a
	// later session starts a new follower.
	ctx3, cancel3 := context.WithCancel(context.Background())
	_ = f.hold(ctx3, run, nil)
	ended = <-started
	cancel3()
	select {
	case <-ended:
	case <-time.After(2 * time.Minute): // a bound against a hang only
		t.Fatal("the follower outlived its last session's context")
	}
	if n := runs.Load(); n != 2 {
		t.Fatalf("%d followers, want 2", n)
	}
}

// An earlier change (nfltr-relay's spec/MachineAuth.tla RenewalBeforeExpiry,
// mutant keeper-not-run): a client session's organisation follower follows
// the CRL on this machine's relay certificate for as long as sessions run,
// so it renews that certificate meanwhile.
func TestFollowOrgRenewsTheRelayCertificate(t *testing.T) {
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable) // the follow retries
	}))
	t.Cleanup(relay.Close)
	host := relay.Listener.Addr().String()
	t.Setenv("NFLTR_SERVER", host)
	t.Setenv("NFLTR_PROXY_URL", "")
	t.Setenv("HTTP_SERVER_ADDR", relay.URL)
	t.Setenv("RPC_TLS", "true")
	machinetest.Enrolled(t, host)
	now := time.Now()
	o := orgmachinetest.New(t, now)
	dir := t.TempDir()
	o.Enrol(t, dir, "web", now, "web")
	id, err := orgid.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	stop := FollowOrg(t.Context(), id)
	defer stop()
	mc := machinecli.For(host, true, false)
	for deadline := stalltest.NewDeadline(5 * time.Second); !mc.Renewing(); time.Sleep(10 * time.Millisecond) {
		if deadline.Passed() {
			t.Fatal("the organisation follower did not renew the relay certificate")
		}
	}
}

// An idle process does not wake to re-read its organisation files while
// it gets their change notices (watchOrg's backstop is for a watch that
// failed; an overflow re-reads): the 10 s timer an idle Android forward
// woke on.
func TestWatchOrgDoesNotPollWithChangeNotices(t *testing.T) {
	dir := t.TempDir()
	var reloads atomic.Int32
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		watchOrg(dir, func(time.Time) (bool, error) { reloads.Add(1); return false, nil }, 10*time.Millisecond, stop)
	}()
	time.Sleep(300 * time.Millisecond)
	if n := reloads.Load(); n != 0 {
		t.Fatalf("%d re-reads in 300 ms without a change (backstop 10 ms): polling although the watch works", n)
	}
	if err := os.WriteFile(filepath.Join(dir, "crl.der"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for deadline := stalltest.NewDeadline(5 * time.Second); reloads.Load() == 0; time.Sleep(10 * time.Millisecond) {
		if deadline.Passed() {
			t.Fatal("a write was not re-read within 5 s")
		}
	}
	close(stop)
	<-done
}

// A mapping holds the organisation follower only while a session runs
// (an idle forward follows no CRL); the first session
// after the follower stood still longer than orgid.FollowEvery (or ever)
// reads the CRL afresh before it opens, the bound the follower's own
// backstop read kept (FollowOrgFresh).
func TestOrgFollowerRefreshesAfterAnIdleGap(t *testing.T) {
	var f orgFollower
	var refreshes atomic.Int32
	refresh := func(_ context.Context, idle bool) { // FollowOrgFresh's CRL read
		if idle {
			refreshes.Add(1)
		}
	}
	run := func(ctx context.Context) { <-ctx.Done() }
	f.hold(t.Context(), run, refresh)()
	if n := refreshes.Load(); n != 1 {
		t.Fatalf("first session: %d fresh reads, want 1", n)
	}
	stop := f.hold(t.Context(), run, refresh) // within FollowEvery of the last: none
	f.hold(t.Context(), run, refresh)()       // the follower runs: none
	stop()
	if n := refreshes.Load(); n != 1 {
		t.Fatalf("within FollowEvery: %d fresh reads, want 1", n)
	}
	f.mu.Lock()
	f.ended = time.Now().Add(-orgid.FollowEvery - time.Second)
	f.mu.Unlock()
	f.hold(t.Context(), run, refresh)()
	if n := refreshes.Load(); n != 2 {
		t.Fatalf("after an idle gap past FollowEvery: %d fresh reads, want 2", n)
	}
	f.hold(t.Context(), run, nil)() // FollowOrg (nfltr pipe): never
}

// A forward whose CRL lapses within orgid.FollowEvery of its last session
// holds the newer one, which the relay has, before its next session: the
// follower's own read comes only beside the session, which was refused
// first and ended that read, at every try.
func TestFollowOrgTakesTheCRLThatReplacedALapsedOne(t *testing.T) {
	//serial: sets NFLTR_CONFIG and the relay's address (t.Setenv) and the process's credential cache
	//realclock: a relay on a real socket; the certificates are read at the wall clock
	now := time.Now()
	past := now.Add(-orgpki.CRLLife) // the CRL held lapses at now
	o := orgmachinetest.New(t, past)
	issuer := o.Issuer.Cert().Raw
	var published atomic.Pointer[[]byte]
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := published.Load(); p != nil && r.URL.Path == mailboxclient.OrgCRLPath(o.Issuer.OrgID()) {
			time.Sleep(200 * time.Millisecond) // a relay some way off
			_, _ = w.Write(*p)
			return
		}
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(relay.Close)
	host := relay.Listener.Addr().String()
	t.Setenv("NFLTR_SERVER", host)
	t.Setenv("NFLTR_PROXY_URL", "")
	t.Setenv("HTTP_SERVER_ADDR", relay.URL)
	machinetest.Enrolled(t, host)
	dir := orgDir()
	o.Enrol(t, dir, "web", past, "web")
	id, err := orgid.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	FollowOrgFresh(t.Context(), id)() // a session; the relay holds no newer CRL yet
	der, err := o.Issuer.CRL(now)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := json.Marshal(orgid.CRLMessage{CRL: der, Issuer: issuer})
	if err != nil {
		t.Fatal(err)
	}
	published.Store(&msg)
	stop := FollowOrgFresh(t.Context(), id) // the next, within FollowEvery
	defer stop()
	if held, err := os.ReadFile(filepath.Join(dir, orgid.CRLFile)); err != nil || !bytes.Equal(held, der) { // #nosec G304 -- the test's own file
		t.Fatalf("the session starts with the lapsed CRL (%v), though the relay holds a newer one", err)
	}
}

// A renewal written while no session held the follower (between two
// sessions of a forward, within orgid.FollowEvery of the last) is the
// next session's certificate: the follower's start re-reads the
// organisation files, which no watch followed meanwhile
// (TestLifetimeMatrix/forward-connects/+8d: a forward woken days later
// kept presenting the expired certificate its keeper had just renewed).
func TestFollowOrgTakesARenewalBetweenSessions(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json")) // no relay account
	now := time.Now()
	o := orgmachinetest.New(t, now)
	dir := t.TempDir()
	o.Enrol(t, dir, "web", now, "web")
	id, err := orgid.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	FollowOrgFresh(t.Context(), id)() // a session; the follower ends with it
	// the keeper's renewal, no session open: new files (another
	// enrolment's, a new key) written over the old
	next := t.TempDir()
	renewed := o.Enrol(t, next, "web2", now, "web")
	files, err := os.ReadDir(next)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(next, f.Name())) // #nosec G304 -- the test's own files
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, f.Name()), b, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	stop := FollowOrgFresh(t.Context(), id) // the next session, within FollowEvery
	defer stop()
	got, err := id.Certificate()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Certificate[0], renewed.Raw) {
		t.Fatal("the session after a renewal presents the certificate before it")
	}
}

// A process whose checkpoint lapsed reads the published one before its next
// session; one whose checkpoint is valid reads nothing.
func TestClientTakesACheckpointPastItsLapse(t *testing.T) {
	t.Parallel()
	now := time.Now()
	o := orgmachinetest.New(t, now)
	dir := t.TempDir()
	o.Enrol(t, dir, "web", now, "web")
	id, err := orgid.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	reads := 0
	catchUpLapsed(id, now, func(*orgid.Identity) { reads++ })
	if reads != 0 {
		t.Fatal("read the member log with a valid checkpoint held")
	}
	past := now.Add(orglog.MaxCheckpointLife) // the held one, an hour old at now, has lapsed
	catchUpLapsed(id, past, func(m *orgid.Identity) {
		reads++
		if _, err := m.TakeGossip(nil, nil, o.CheckpointAt(t, now)); err != nil {
			t.Fatal(err)
		}
	})
	if reads != 1 {
		t.Fatalf("%d reads past the lapse, want 1", reads)
	}
	if _, until, ok := id.Verifier().CheckpointTime(); !ok || until.Before(past.Truncate(time.Second)) {
		t.Fatalf("the checkpoint held lapses at %s (valid %v), want the published one's", until, ok)
	}
}

// A machine whose daemon renewed it into a rotated root holds the old
// issuer's CRL still: before its first session the client reads the new
// issuer's, and is then admitted what it reaches. It reads nothing while
// the CRL held counts, and reads again once that one lapsed.
func TestClientTakesTheCRLOfARotatedIssuer(t *testing.T) {
	t.Parallel()
	now := time.Now()
	o := orgmachinetest.New(t, now)
	dir, peerDir := t.TempDir(), t.TempDir()
	o.Enrol(t, dir, "laptop", now, "web")
	reads := 0
	load := func(at time.Time, read func(*orgid.Identity)) *orgid.Identity {
		t.Helper()
		m, err := orgid.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		catchUpCRL(m, dir, at, func(m *orgid.Identity) {
			reads++
			if read != nil {
				read(m)
			}
		})
		return m
	}
	load(now, nil)
	if reads != 0 {
		t.Fatal("read the CRL with a valid one of its issuer held")
	}
	load(now.Add(orgpki.CRLLife), nil)
	if reads != 1 {
		t.Fatalf("%d reads past the CRL's lapse, want 1", reads)
	}

	old, err := os.ReadFile(filepath.Join(dir, orgid.CRLFile)) // #nosec G304 -- the test's own file
	if err != nil {
		t.Fatal(err)
	}
	o.Rotate(t, now)
	o.Enrol(t, dir, "laptop-2", now, "web") // as the daemon's renewal: the new root and issuer
	o.Enrol(t, peerDir, "db", now, "web")
	published, err := os.ReadFile(filepath.Join(dir, orgid.CRLFile)) // #nosec G304 -- the test's own file
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, orgid.CRLFile), old, 0o600) // and no CRL
	}
	if err != nil {
		t.Fatal(err)
	}
	peer, err := orgid.Load(peerDir)
	if err != nil {
		t.Fatal(err)
	}
	served, err := peer.Certificate()
	if err != nil {
		t.Fatal(err)
	}
	certs := make([]*x509.Certificate, len(served.Certificate))
	for i, der := range served.Certificate {
		if certs[i], err = x509.ParseCertificate(der); err != nil {
			t.Fatal(err)
		}
	}
	reads = 0
	m := load(now, func(m *orgid.Identity) {
		if _, err := m.CheckServer(certs, "db", now); err == nil || !strings.Contains(err.Error(), "no CRL") {
			t.Fatalf("before the read: %v, want no CRL of the issuer", err)
		}
		if _, err := m.TakeCRL(published, o.Issuer.Cert().Raw, now); err != nil {
			t.Fatal(err)
		}
	})
	if reads != 1 {
		t.Fatalf("%d reads after a rotation, want 1", reads)
	}
	if _, err := m.CheckServer(certs, "db", now); err != nil {
		t.Fatalf("after the read: %v", err)
	}
	if load(now, nil); reads != 1 {
		t.Fatal("the CRL read was not kept: the next command read it again")
	}
}

// The first command after a rotation waits for this machine's service to
// renew it into the new root, reads nothing at the root of its
// organisation, and gives up when no service renews.
func TestFirstSessionAfterARotationWaitsForTheRenewal(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name    string
		renewed time.Duration
		took    time.Duration
	}{
		{"not behind", 0, 0},
		{"the service renews", 2 * time.Second, 2 * time.Second},
		{"no service", time.Hour, renewWait},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				start, held := time.Now(), time.Duration(0)
				waitRenewed(func() bool { return held < c.renewed }, func() { held = time.Since(start) })
				if took := time.Since(start); took != c.took {
					t.Fatalf("waited %s, want %s", took, c.took)
				}
			})
		})
	}
}
