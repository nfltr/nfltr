// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/relay/client/dirwatch"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// ClientOrg is a client session's organisation identity (nfltr pipe,
// forward, cp, a connect: mapping): nil (plain) when the caller
// asked for plain (--plain, plain: true) or this machine is not enrolled
// (no organisation directory); else organisation mode, never chosen by
// anything the relay says (relay spec/proverif/e2ee_tcp.pv mutant
// downgrade-plain), and an enrolment that exists but cannot be read
// refuses the session, never plain.
func ClientOrg(plain bool) (*orgid.Identity, error) {
	if plain {
		return nil, nil
	}
	return clientOrg(orgDir(), loadClientOrg)
}

// ClientOrgLoader is ClientOrg read later (nfnet.Config.LoadOrg, beside
// the session's open): nil (plain) on the same terms, else
// the read, once per process. Only whether the machine is enrolled is
// decided now, and that alone chooses the mode.
func ClientOrgLoader(plain bool) (func() (*orgid.Identity, error), error) {
	if plain {
		return nil, nil
	}
	return clientOrgLoader(orgDir(), loadClientOrg)
}

// clientOrg is ClientOrg for the organisation directory dir, read by load
// when it exists.
func clientOrg(dir string, load func() (*orgid.Identity, error)) (*orgid.Identity, error) {
	l, err := clientOrgLoader(dir, load)
	if l == nil {
		return nil, err
	}
	return l()
}

// clientOrgLoader is ClientOrgLoader for dir, read by load.
func clientOrgLoader(dir string, load func() (*orgid.Identity, error)) (func() (*orgid.Identity, error), error) {
	switch _, err := os.Stat(dir); {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("this machine's organisation enrolment: %w (--plain reaches a plain service on purpose)", err)
	}
	return func() (*orgid.Identity, error) {
		m, err := load()
		if err != nil {
			return nil, fmt.Errorf("%w (--plain reaches a plain service on purpose)", err)
		}
		return m, nil
	}, nil
}

// loadClientOrg is this machine's organisation identity for its client
// sessions, read once per process; FollowOrg keeps it current while a
// session holds it.
var loadClientOrg = sync.OnceValues(func() (*orgid.Identity, error) {
	m, err := orgid.Load(orgDir())
	if err == nil {
		catchUpLog(m)
		waitRenewed(m.RootBehind, func() { _, _ = m.Reload(time.Now()) })
		catchUpCRL(m, orgDir(), time.Now(), func(m *orgid.Identity) { refreshCRL(context.Background(), m) })
		catchUpCustomers(m, orgDir())
	}
	return m, err
})

// catchUpLog takes the member log the issuer last published, and the
// checkpoint it carries, into m once,
// before the process's first session: a client run with no
// keeper beside it (nfltr pipe) learns a machine that joined after its
// own log.jsonl was written. Only entries m's pinned log takes count (the
// relay can withhold, not admit); a failed read changes nothing.
func catchUpLog(m *orgid.Identity) {
	mb, err := OrgRelay("")
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), catchUpWait)
	defer cancel()
	msg, err := orgenrol.PulledLog(ctx, DeclareOrg(mb, mailboxclient.ShareMember), m.OrgID(), 0)
	if err == nil && msg.Lines != nil {
		_, _ = m.TakeSequenced(msg.Lines, msg.Checkpoint) // and its checkpoint
	}
}

// waitRenewed waits, while the log just read names a new root and this
// machine's certificate is still under the old one (behind), for its
// service to renew it, reading its files again (reload): the service
// starts at that log, and the first command after a rotation was refused
// though the next one opened. It gives up at renewWait: with no service
// the session is refused and says why.
func waitRenewed(behind func() bool, reload func()) {
	for end := time.Now().Add(renewWait); behind() && time.Now().Before(end); reload() {
		time.Sleep(renewPoll)
	}
}

const (
	renewWait = 10 * time.Second
	renewPoll = 100 * time.Millisecond
)

// catchUpLapsed is catchUpLog (read) again once the checkpoint m holds has
// lapsed at now and m's files hold no newer one (a daemon's beside this
// process). A session brings the renewed checkpoint, but only one that
// opens, and past the lapse none does: a forward idle over it refused
// every session until it was restarted (TestLifetimeMatrix
// forward-connects/admin-off-7d). While no admin renews it, each session's
// open reads once, then is refused as before.
func catchUpLapsed(m *orgid.Identity, now time.Time, read func(*orgid.Identity)) {
	lapsed := func() bool {
		_, until, ok := m.Verifier().CheckpointTime()
		return !ok || !now.Before(until)
	}
	if !lapsed() {
		return
	}
	if _, _ = m.Reload(now); lapsed() {
		read(m)
	}
}

// catchUpCRL reads the relay's copy of the CRL (read) when the one in dir
// admits no one under the issuer of m's own certificate: a machine that
// serves nothing holds a CRL only from its joining, and its daemon's
// renewal into a rotated root brings the new issuer's certificate without
// that issuer's CRL. Every session of a client with no follower ahead of it
// (nfltr pipe) was refused from the rotation on. While the CRL held
// counts, and for a certificate the relay renewed (it names no issuer),
// nothing is read.
func catchUpCRL(m *orgid.Identity, dir string, now time.Time, read func(*orgid.Identity)) {
	cert, err := m.Certificate()
	if err != nil || len(cert.Certificate) < 2 {
		return
	}
	issuer, err := x509.ParseCertificate(cert.Certificate[1])
	if err != nil {
		return
	}
	der, err := os.ReadFile(filepath.Join(dir, orgid.CRLFile)) // #nosec G304 -- this machine's own organisation directory
	if err == nil {
		if crl, err := x509.ParseRevocationList(der); err == nil && crl.CheckSignatureFrom(issuer) == nil && now.Before(crl.NextUpdate) {
			return
		}
	}
	read(m)
}

// catchUpWait bounds each one read of catchUpLog and refreshCRL.
const catchUpWait = 3 * time.Second

// FollowOrg keeps m, the client sessions' organisation identity
// (ClientOrg), current while the caller's session runs: re-read at each
// change of its files (watchOrg) and following the organisation's CRL
// pushes itself (orgid.Follow over OrgRelay), so a revoked agent's
// sessions end at the push, not at the next reread.
// One follower however many sessions hold it; it ends with the last
// holder's stop or context, and that stop returns only once it has
// returned (guard TestOrgFollowerEndsWithItsLastSession; it
// ran on context.Background() for the process's life). Without a relay
// account it watches the files only; with one it renews the relay machine
// certificate meanwhile (RenewOrgRelay, guard
// TestFollowOrgRenewsTheRelayCertificate). nil m (plain) holds nothing.
func FollowOrg(ctx context.Context, m *orgid.Identity) (stop func()) {
	return followOrg(ctx, m, false)
}

// FollowOrgFresh is FollowOrg for a session of a long-lived process (a
// forward, an nfltr up mapping) that follows only while sessions run: when
// the follower stood still longer than orgid.FollowEvery (or never ran), it
// first re-reads the organisation files and the relay's copy of the CRL
// (within catchUpWait), so the session starts with a CRL as fresh as the
// follower's own backstop read kept it. A failed read leaves the CRL held,
// refused once lapsed as before (guard TestOrgFollowerRefreshesAfterAnIdleGap).
func FollowOrgFresh(ctx context.Context, m *orgid.Identity) (stop func()) {
	return followOrg(ctx, m, true)
}

// refreshCRL takes the relay's copy of m's CRL (TakeCRL's rule), within
// catchUpWait.
func refreshCRL(ctx context.Context, m *orgid.Identity) {
	mb, err := OrgRelay("")
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, catchUpWait)
	defer cancel()
	p, err := mb.OrgCRL(ctx, m.OrgID())
	if err != nil || p == nil {
		return
	}
	if cm, err := orgid.WholeCRL(ctx, mb, m.OrgID(), p); err == nil {
		_, _ = m.TakeCRL(cm.CRL, cm.Issuer, time.Now())
	}
}

// followOrg is FollowOrg; fresh: FollowOrgFresh's CRL read after an idle
// gap. Each start of the follower first re-reads m's files, which no watch
// followed while it stood still: a renewal between two sessions (the
// keeper's, of an expired certificate) is the next session's certificate
// (guard TestFollowOrgTakesARenewalBetweenSessions).
func followOrg(ctx context.Context, m *orgid.Identity, fresh bool) (stop func()) {
	if m == nil {
		return func() {}
	}
	catchUpLapsed(m, time.Now(), catchUpLog) // also while another session holds the follower
	if fresh {
		// A CRL that lapsed within orgid.FollowEvery of the last session: the
		// follower reads it only beside the session, which is refused first
		// and ends that read, so a forward refused every session
		// (TestLifetimeMatrix forward-connects/admin-off-7d, now and then).
		catchUpCRL(m, orgDir(), time.Now(), func(m *orgid.Identity) { refreshCRL(ctx, m) })
	}
	refresh := func(ctx context.Context, idle bool) {
		_, _ = m.Reload(time.Now())
		if fresh && idle {
			refreshCRL(ctx, m)
		}
	}
	return clientOrgFollower.hold(ctx, func(ctx context.Context) {
		defer RenewOrgRelay(ctx, "")() // the CRL follow signs in with this machine's certificate for hours
		var wg sync.WaitGroup
		wg.Go(func() { watchOrg(orgDir(), m.Reload, orgReload, ctx.Done()) })
		if mb, err := OrgRelay(""); err == nil {
			wg.Go(func() { orgid.Follow(ctx, mb, m, slog.Default()) })
		}
		wg.Wait()
	}, refresh)
}

// clientOrgFollower is loadClientOrg's follower (FollowOrg).
var clientOrgFollower orgFollower

// orgFollower runs one follower while it has holders (as relay client
// machinecred.Credential.Run does its renewer).
type orgFollower struct {
	mu      sync.Mutex
	holders int
	cancel  context.CancelFunc
	done    chan struct{}
	ended   time.Time // the last follower's end
}

// hold starts run unless it runs already and holds it until stop or ctx's
// end; the last holder's release cancels run's context and waits for it.
// refresh, when set, runs before each start; idle: more than
// orgid.FollowEvery after the last follower ended (or the first).
func (f *orgFollower) hold(ctx context.Context, run func(context.Context), refresh func(ctx context.Context, idle bool)) (stop func()) {
	f.mu.Lock()
	if f.holders == 0 {
		if refresh != nil {
			refresh(ctx, f.ended.IsZero() || time.Since(f.ended) > orgid.FollowEvery)
		}
		rctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		done := make(chan struct{})
		f.cancel, f.done = cancel, done
		go func() {
			defer close(done)
			run(rctx)
		}()
	}
	f.holders++
	f.mu.Unlock()
	var once sync.Once
	release := func() {
		once.Do(func() {
			f.mu.Lock()
			f.holders--
			last, cancel, done := f.holders == 0, f.cancel, f.done
			f.mu.Unlock()
			if last {
				cancel()
				<-done
				f.mu.Lock()
				if f.holders == 0 {
					f.ended = time.Now()
				}
				f.mu.Unlock()
			}
		})
	}
	unwatch := context.AfterFunc(ctx, release)
	return func() {
		unwatch()
		release() // waits for a release the context's end began
	}
}

// orgDir is this machine's organisation directory (orgmachine.Dir under
// nfltr's config directory): it exists once the machine enrolled.
func orgDir() string { return orgmachine.Dir(filepath.Dir(cliconfig.ConfigPath())) }

// orgReload is the backstop of watchOrg: how often a process re-reads its
// organisation files when it gets no change notices of them.
const orgReload = 10 * time.Second

// OrgMachine is this machine's organisation identity (orgmachine.Dir under
// nfltr's config directory), read once per process and re-read at each
// change of its files (watchOrg).
var OrgMachine = sync.OnceValues(func() (*orgmachine.Machine, error) {
	m, err := orgmachine.Open(orgDir())
	if err == nil {
		go watchOrg(orgDir(), m.Reload, orgReload, nil)
	}
	return m, err
})

// watchOrg re-reads an organisation directory's files with reload at each
// change notice of dir (dirwatch: a renewal, a CRL, a root, as the
// processes that hold the push or a Keeper write them into every machine
// directory by a rename, or as a person copies one over the old in place),
// so a process that follows neither takes a revocation in milliseconds,
// not at its next reread; at a watch error (an overflow lost a notice);
// and every backstop only when it gets no notices (a file system without
// them): an idle process does not wake on a timer (guard
// TestWatchOrgDoesNotPollWithChangeNotices). Until stop.
func watchOrg(dir string, reload func(time.Time) (bool, error), backstop time.Duration, stop <-chan struct{}) {
	var events <-chan string
	var errs <-chan error
	files := []string{orgid.RootFile, orgid.CertFile, orgid.KeyFile, orgid.CRLFile, orgid.IssuersFile, orgid.CheckpointFile,
		orgid.StatusFile, orgid.GrantsFile, orgid.RevokesFile, orgid.LogFile, orgid.DelegationFile}
	for i, f := range files {
		files[i] = filepath.Join(dir, f)
	}
	if w, err := dirwatch.New(dir, files...); err != nil {
		slog.Warn("org: no change notices for the organisation files; re-read every "+backstop.String(), "dir", dir, "err", err)
	} else {
		defer w.Close()
		events, errs = w.Events, w.Errors
	}
	var tick <-chan time.Time
	var t *time.Ticker
	defer func() {
		if t != nil {
			t.Stop()
		}
	}()
	poll := func() { // no notices (any more): the backstop
		t = time.NewTicker(backstop)
		tick = t.C
	}
	if events == nil {
		poll()
	}
	for {
		select {
		case <-stop:
			return
		case <-tick:
		case _, ok := <-events:
			if !ok {
				events = nil
				poll()
				continue
			}
		case _, ok := <-errs: // an overflow may have hidden a write
			if !ok {
				errs = nil
				continue
			}
		}
		_, _ = reload(time.Now())
	}
}

// OrgShortName is the label of this machine's organisation in local names
// (svcname.Name.DNS): its id, o-<hash>, "" when not enrolled. The short
// name the root signs (orgid.ShortName in the relay) replaces the
// id here once the relay requirement carries it.
func OrgShortName() string {
	m, err := ClientOrg(false)
	if err != nil || m == nil {
		return ""
	}
	return m.OrgID()
}
