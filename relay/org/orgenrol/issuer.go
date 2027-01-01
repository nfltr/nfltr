// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/dirwatch"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"

	"github.com/nfltr/nfltr/relay/org/internal/orgfiles"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// serveWait: one long-poll of the requests; also the backstop for a CRL
// another process wrote (nfltr org revoke, an account-revocation tie-in)
// whose file-change notice was lost (watchDir): that write is published at
// once on its notice, at the latest at the next round
// (spec/enrol/RevokePush.tla EventBound, BackstopBound).
const serveWait = 10 * time.Second

// copyEvery: the issuer puts the relay's copy of its CRL again this often
// (and at once when the CRL changes): the copy is in the relay's process
// and a restart loses it. CrlCarriers.tla CurrentWithoutMailbox needs
// copyEvery + orgid.FollowEvery under orgid.CRLWarnAge - orgpki.CRLEvery
// (QuietWhileIssuerUp).
const copyEvery = 5 * time.Minute

// statusEvery: the issuer signs its status and puts the relay's copy again
// this often (and at once when it changes): a machine's access rules end
// orgid.RulesLife after the signing of the status it holds, so
// statusEvery + orgid.StatusEvery stays well under it.
const statusEvery = time.Minute

// CRLCopyWriter is a Mailbox that also keeps the relay's own copy of the
// organisation's CRL (mailboxclient.Client.PutOrgCRL; the relay server's
// /api/v1/org-crl/<org id>): the CRL's carrier apart from the mailbox
// service, which members read too (orgid.CRLCopy). The issuer puts the
// same orgid.CRLMessage it publishes.
type CRLCopyWriter interface {
	PutOrgCRL(ctx context.Context, orgID string, msg []byte) error
}

// StatusCopyWriter is a Mailbox that also keeps the relay's copy of the
// organisation's signed status (mailboxclient.Client.PutOrgStatus;
// the relay server's /api/v1/org-status/<org id>): what the dashboard and
// `nfltr org status --relay` read. The issuer puts it when it changes and
// every minute (the copy is in the relay's process, and a machine's
// access rules need a status signed within orgid.RulesLife).
type StatusCopyWriter interface {
	PutOrgStatus(ctx context.Context, orgID string, msg []byte) error
}

// MailboxSeqs is a Mailbox that says the last number the relay gave in each
// mailbox whose name starts with prefix (mailboxclient.Client.LastSeqs):
// how the issuer finds that the relay was put back from an older copy
// (Service.Run). Without it a failed read alone says so.
type MailboxSeqs interface {
	LastSeqs(ctx context.Context, prefix string) (map[string]uint64, error)
}

// sinkClient posts to an URL audit sink (ExportAudit).
var sinkClient = &http.Client{Timeout: 30 * time.Second}

// serveLock: the file a Service holds while it serves its directory.
const serveLock = "serve.lock"

// serveGuard: held across every try of serveLock, so that a try never
// meets Serving's probe of it (an instant's hold) and takes it for a
// Service (TestServingProbeNeverStopsAStartingIssuer).
const serveGuard = "serve.guard.lock"

// tryServeLock is orgfiles.TryLock of dir's serve lock under serveGuard;
// a probe gives the serve lock back before the guard (Serving).
func tryServeLock(dir string, probe bool) (unlock func(), err error) {
	guard, err := orgfiles.Lock(filepath.Join(dir, serveGuard))
	if err != nil {
		return nil, err
	}
	defer guard()
	unlock, err = orgfiles.TryLock(filepath.Join(dir, serveLock))
	if probe && err == nil {
		unlock()
	}
	return unlock, err
}

// Serving is whether a process serves the issuer directory dir now (a
// Service holds its lock): nfltr org status.
func Serving(dir string) bool {
	_, err := tryServeLock(dir, true)
	return errors.Is(err, orgfiles.ErrLocked)
}

// ErrServing: another process serves this issuer directory already.
var ErrServing = errors.New("the organisation's issuer is served by another process already")

// ShareRelease is the mailbox declaration (the relay server
// mailbox.ShareRelease, on an ack) by which a machine gives its hold of a
// shared mailbox up; on a hold that is not the caller's it changes
// nothing.
const ShareRelease = "release"

// HoldServeLock takes the serve lock of the issuer directory dir, waiting
// until ctx ends for a Service serving it to stop (one stops at the move's
// fence): nfltr org move send gives the holds up only while it holds it,
// so no publish read before the fence lands after the release
// (spec/orgmove/OrgHolds.tla Lock, OldCannotWrite). ErrServing when ctx
// ends first.
func HoldServeLock(ctx context.Context, dir string) (unlock func(), err error) {
	for {
		unlock, err := tryServeLock(dir, false)
		if !errors.Is(err, orgfiles.ErrLocked) {
			if err == nil {
				traceHold("lock", "", dir)
			}
			return unlock, err
		}
		select {
		case <-ctx.Done():
			return nil, ErrServing
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// ReleaseHolds gives this machine's holds of the organisation's shared
// mailboxes up (mb declares ShareRelease): the root, CRL and answers
// broadcasts and the enrol drop box stay, with their messages, vacant
// until the next issuer's holder declaration takes them (the relay server
// spec/Reach.tla GiveUp; spec/orgmove/OrgHolds.tla Release). Run again,
// it changes nothing.
func ReleaseHolds(ctx context.Context, mb Mailbox, orgID string) error {
	for _, name := range []string{orgpki.RootMailbox(orgID), orgid.CRLMailbox(orgID), orgpki.AnswersMailbox(orgID), orgpki.EnrolMailbox(orgID), orgpki.MemberLogMailbox(orgID)} {
		if err := mb.Ack(ctx, name, 0); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	traceHold("release", orgID, "")
	return nil
}

// Service is the issuer's mailbox service over the issuer directory Dir
// (orgissuer): it answers each request under the directory's lock
// (Enrol.tla Issue: the decision is the log's as of now), signs the next
// CRL before NextUpdate (Republish), and publishes the CRL and the root
// whenever they change (the push). One per directory.
type Service struct {
	Mailbox Mailbox
	Dir     string
	Logger  *slog.Logger
	// MachineOf, when set, is the machine id of a machine name of the
	// relay account ("" when it has none): an enrolment whose token's name
	// is not the request's sender's account machine name is refused.
	MachineOf func(ctx context.Context, name string) (string, error)
	// Now and Wait (one long-poll of the requests): zero is time.Now and
	// 10 s.
	Now  func() time.Time
	Wait time.Duration
	// noWatch: no file-change notices, the rounds alone (watchDir's
	// backstop). A test in a synctest bubble sets it: the watcher waits in
	// a system call, which holds the bubble's clock.
	noWatch bool
	// segment and answerLog, when set, are orgpki.LogSegmentBytes and
	// answerLogBytes (tests: a long log is slow to make).
	segment, answerLog int
	// copyMost, when set, is orgid.MaxCRLCopy (tests).
	copyMost int
}

type service struct {
	Service
	org string
	// The issuer as last replayed, and the log's size then: replayed
	// again only when another process wrote the log.
	iss     *orgpki.Issuer
	logSize int64
	hosted  bool // the re-date key was there when iss was opened
	// strangers: the entries strangersEntry refused.
	strangers uint64
	// What the relay holds (published by this service).
	pubRoot, pubCRL, pubCRLIssuer []byte
	pubLog                        map[string]pubSegment // the member log's messages, by replace key
	pubRootAt                     time.Time
	// The CRL last put on the relay's copy, and when (putCopy).
	copyCRL []byte
	copyAt  time.Time
	// The status last put on the relay's copy (its body without At), and
	// when (putStatus).
	copyStatus   []byte
	copyStatusAt time.Time
	// pubs: the round's publishes since its read, -1 before it read
	// (the OrgHolds trace's write line).
	pubs int
	// serving: Run holds Dir's serve lock for this service. A test's own
	// service beside a fleet's holds none, so its rounds are no steps of
	// OrgHolds and are not traced.
	serving bool
	// relayLost: a read of the requests failed, or the relay was put back
	// from an older copy, since the last status put: the next round puts it
	// at once, and again until the relay takes it.
	relayLost bool
	// seqs: the last number the relay gave a message of this service, by
	// mailbox; unnamed: those it did not name when last asked (relayOlder).
	seqs    map[string]uint64
	unnamed map[string]bool
	// signFrom: a CRL signed before it is signed anew: this start, or when
	// the relay was seen put back. A relay restored from a backup trusts no
	// list from before the restore (spec/RelayRestored.tla SignList).
	signFrom time.Time
	// failingSince: the first of the current run of failed maintain
	// rounds (zero while they succeed; maintained).
	failingSince time.Time
	// signFailingSince: the first of the current run of failed status
	// signatures (zero while they succeed); signWarned: its warning is
	// logged (signFailed).
	signFailingSince time.Time
	signWarned       bool
}

// rootEvery: the root is published again this often (its message would
// outlive no mailbox TTL: the relay keeps a message at most 7 days).
const rootEvery = 24 * time.Hour

// Run serves until ctx ends; ErrServing when another process serves Dir,
// orgpki.ErrMoved once the directory's log ends in a move's fence.
func (c Service) Run(ctx context.Context) (err error) {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Wait <= 0 {
		c.Wait = serveWait
	}
	mb, logger := c.Mailbox, c.Logger
	unlock, err := tryServeLock(c.Dir, false)
	if errors.Is(err, orgfiles.ErrLocked) {
		return ErrServing
	}
	if err != nil {
		return err
	}
	defer unlock()
	// A stopped server's record of a failing publish: this one records its own.
	_ = os.Remove(filepath.Join(c.Dir, publishFailingFile))
	if err := os.MkdirAll(filepath.Join(c.Dir, spoolDir), 0o700); err != nil { // nosemgrep: incorrect-default-permission -- the issuer's private directory, owner only (0700)
		return err
	}
	s := &service{Service: c, serving: true, seqs: map[string]uint64{}, unnamed: map[string]bool{}}
	s.forget() // nothing is known of the relay yet
	s.signFrom = c.Now()
	if err := s.with(func(iss *orgpki.Issuer, _ *orgissuer.Store) error { s.org = iss.OrgID(); return nil }); err != nil {
		return err
	}
	if err := s.checkPublishedHead(ctx); err != nil {
		return err
	}
	traceHold("start", s.org, c.Dir)
	defer func() { traceHoldEnd(s.org, c.Dir, err) }() // before unlock: the lock is free after it
	var wake <-chan struct{}
	if !c.noWatch {
		var stopWatch func()
		wake, stopWatch = watchDir(c.Dir, logger)
		defer stopWatch()
	}
	var cursor uint64
	posted := map[uint64]string{} // answered and not yet acknowledged: seq to spool file
	failing := 0                  // the rounds in a row with an answer not posted
	// again: the relay may hold an older state than it did, so all is put
	// again, and the requests, whose numbers may have gone back too, are read
	// from the first (those acknowledged are gone; one answered is answered
	// the same from its spool).
	again := func() {
		s.forget()
		s.relayLost = true
		cursor = 0
		clear(posted)
	}
	for ctx.Err() == nil {
		if s.relayOlder(ctx) {
			logger.Warn("org issuer: the relay holds an older state than it did (its server was restored from a copy): everything published is put again")
			again()
			s.seqs = map[string]uint64{} // not at a failed read: after one, they tell a restore from an outage
			s.signFrom = c.Now()
		}
		err := s.publishRound(ctx, c.Now())
		if errors.Is(err, orgpki.ErrMoved) {
			return err // the organisation moved to another machine (nfltr org move send)
		}
		if ctx.Err() == nil {
			s.maintained(err, c.Now())
			if _, err := ExportAudit(ctx, c.Dir, sinkClient); err != nil && ctx.Err() == nil {
				logger.Warn("org issuer: the audit sink did not take the sessions (again next round; nothing is lost)", "error", err)
			}
		}
		// The round: a notice ends it at once, and the loop maintains
		// (RevokePush.tla Read: a notice taken before the read; one that
		// came during the maintain is still in wake).
		pctx, cancel := context.WithCancel(ctx)
		go func() {
			select {
			case <-wake:
				cancel()
			case <-pctx.Done():
			}
		}()
		envs, _, err := mb.Pull(pctx, orgpki.EnrolMailbox(s.org), cursor, 0, c.Wait)
		woken := pctx.Err() != nil && ctx.Err() == nil
		cancel()
		if err != nil {
			if ctx.Err() == nil && !woken {
				again()
				logger.Warn("org issuer: requests not read (again shortly)", "error", err)
				select {
				case <-ctx.Done():
				case <-wake:
				case <-time.After(c.Wait):
				}
			}
			continue
		}
		// Each request is answered once (posted: the answered past the
		// cursor, with their spool files) and acknowledged in order: the
		// cursor moves through the answered prefix only, so a request not
		// answered is read again, as before. One whose answer the relay
		// refuses for the answer's own sake is passed over, and those
		// behind it are answered meanwhile (TestIssuerAnswersPastARefusedAnswer);
		// a relay that takes no answer now (the mailbox full, a rate limit,
		// unreachable) ends the round.
		done := cursor
		var spooled []string
		var failed error
		for _, e := range envs {
			f, ok := posted[e.Seq]
			if !ok {
				var err error
				f, err = s.answer(ctx, e, c.Now())
				if errors.Is(err, orgpki.ErrMoved) {
					return err // unanswered and unacknowledged: the new machine answers it
				}
				if err != nil {
					failed = cmp.Or(failed, err)
					if answerRefused(err) {
						continue
					}
					break
				}
				posted[e.Seq] = f
			}
			if failed == nil {
				done, spooled = e.Seq, append(spooled, f)
			}
		}
		if done > cursor {
			cursor = done
			if err := mb.Ack(ctx, orgpki.EnrolMailbox(s.org), done); err != nil {
				if ctx.Err() == nil {
					logger.Warn("org issuer: requests not acknowledged", "error", err)
				}
				continue
			}
			for _, f := range spooled {
				_ = os.Remove(f) // acknowledged: never read again
			}
			maps.DeleteFunc(posted, func(seq uint64, _ string) bool { return seq <= done })
		}
		// A failed post is tried again after a wait that doubles to a
		// minute (the unanswered are read again at once otherwise: a full
		// answers mailbox made that 6 posts a second for two days), and
		// logged once until posts succeed again
		// (TestIssuerBacksOffWhileTheAnswersAreFull). A notice still ends
		// the wait: the round maintains first.
		switch {
		case failed == nil && failing > 0:
			logger.Info("org issuer: answers posted again", "failed_rounds", failing)
			failing = 0
		case failed != nil && ctx.Err() == nil:
			if failing == 0 {
				logger.Warn("org issuer: answer not posted (the request is read again; tried again with a growing wait, logged once until answers are posted again)", "error", failed)
			}
			failing++
			select {
			case <-ctx.Done():
			case <-wake:
			case <-time.After(min(c.Wait/10<<min(failing-1, 10), 6*c.Wait)):
			}
		}
	}
	return nil
}

// watchDir notices another process's write of the issuer's CRL or log
// into dir (nfltr org revoke, the account-revocation tie-in, a rotation):
// one value on wake per burst of writes, kept until taken (RevokePush.tla
// Revoke; mutant clear-wake-after-publish drops one that comes during a
// maintain). Without a watcher (none starts: no inotify or kqueue left)
// wake is nil and the round is the only path, as it is the backstop for
// a lost notice (LoseWake). An overflow counts as a notice. The files are
// named: the two logs are appended in place, which is no change of dir.
func watchDir(dir string, logger *slog.Logger) (wake <-chan struct{}, stop func()) {
	w, err := dirwatch.Files(filepath.Join(dir, orgissuer.CRLFile), filepath.Join(dir, orgissuer.LogFile),
		filepath.Join(dir, orgissuer.MemberLogFile), filepath.Join(dir, orgissuer.IssuersFile))
	if err != nil {
		logger.Warn("org issuer: no file-change notices; a revoke is published at the next round", "every", serveWait, "error", err)
		return nil, func() {}
	}
	c := make(chan struct{}, 1)
	notify := func() {
		select {
		case c <- struct{}{}:
		default: // one is waiting already
		}
	}
	go func() {
		for {
			select {
			case e, ok := <-w.Events:
				if !ok {
					return
				}
				switch filepath.Base(e) {
				case orgissuer.CRLFile, orgissuer.LogFile:
					traceNotice(dir)
					notify()
				case orgissuer.MemberLogFile: // an entry another process appended: published at once (no RevokePush.tla step)
					notify()
				case orgissuer.IssuersFile: // the root's CRL of issuers: published with the root (no RevokePush.tla step)
					notify()
				}
			case _, ok := <-w.Errors:
				if !ok {
					return
				}
				notify()
			}
		}
	}()
	return c, w.Close
}

// size is the audit log's and the member log's (another process appends
// to either: nfltr org token, a revoke).
func (s *service) size() int64 {
	var n int64
	for _, f := range []string{orgissuer.LogFile, orgissuer.MemberLogFile} {
		if fi, err := os.Stat(filepath.Join(s.Dir, f)); err == nil {
			n += fi.Size()
		} else if f == orgissuer.LogFile {
			return -1
		}
	}
	return n
}

// strangersEntry is the refusal of a member-log entry (an enrolment's, an
// append's) no key of the log signed: before the directory's lock, and
// with nothing of the log built again. The lock is taken only when another
// process wrote the log since it was replayed: the key may be new there.
// The issuer's log holds no line for it; this process logs the first, and
// each time their number doubled.
func (s *service) strangersEntry(req orgpki.Request) (refuse string, err error) {
	check := func() error {
		switch {
		case s.iss == nil:
			return nil
		case req.Enrol != nil && req.Enrol.Entry != nil:
			return s.iss.CheckEnrolEntry(*req.Enrol)
		case req.Log != nil:
			return s.iss.CheckLogEntry(req.Log.Line)
		}
		return nil
	}
	cerr := check()
	if cerr != nil && s.size() != s.logSize {
		if err := s.with(func(*orgpki.Issuer, *orgissuer.Store) error { return nil }); err != nil {
			return "", err
		}
		cerr = check()
	}
	if cerr == nil {
		return "", nil
	}
	if s.strangers++; s.strangers&(s.strangers-1) == 0 {
		s.Logger.Warn("org issuer: a member-log entry no key of the log signed is refused", "refused_so_far", s.strangers, "error", cerr)
	}
	return cerr.Error(), nil
}

// with runs f on the issuer under the directory's lock.
func (s *service) with(f func(*orgpki.Issuer, *orgissuer.Store) error) error {
	st, err := orgissuer.LockExisting(s.Dir)
	if err != nil {
		return err
	}
	defer st.Unlock()
	// The re-date key (nfltr org delegate's, no log line) makes the
	// organisation hosted: Open sets it on the issuer.
	_, rerr := os.Stat(st.Path(orgissuer.RedateKeyFile))
	hosted := rerr == nil
	if s.iss == nil || s.size() != s.logSize || hosted != s.hosted {
		if s.iss, err = st.Open(); err != nil {
			return err
		}
	}
	err = f(s.iss, st)
	s.logSize, s.hosted = s.size(), hosted
	return err
}

// answer decides one request and posts the answer under the request's id.
// The decision is kept in the spool (spoolDir) until the request is
// acknowledged, so a request read again (a failed post or ack, a crash) is
// answered as it was: an enrolment redeems its token once. It returns the
// spool file, "" for a payload that is not a request.
func (s *service) answer(ctx context.Context, e mailboxmsg.Envelope, now time.Time) (string, error) {
	var req orgpki.Request
	if err := json.Unmarshal(e.Payload, &req); err != nil || req.ID == "" {
		return "", nil // not a request: nothing to answer
	}
	sum := sha256.Sum256([]byte(req.ID))
	f := filepath.Join(s.Dir, spoolDir, hex.EncodeToString(sum[:]))
	data, err := os.ReadFile(f) // #nosec G304 -- the issuer's own spool, named by a hash
	fresh := os.IsNotExist(err)
	if fresh {
		var refuse string
		if refuse, err = s.strangersEntry(req); err == nil && refuse == "" {
			refuse, err = s.wrongMachine(ctx, req, e.Sender)
		}
		if err == nil {
			data, err = s.decide(ctx, req, cmp.Or(refuse, wrongOrg(req, e.Sender)), now)
		}
		if err == nil {
			err = orgfiles.Write(f, data, 0o600)
		}
	}
	if err != nil {
		return "", err
	}
	var a orgpki.Answer
	_ = json.Unmarshal(data, &a)
	if fresh && a.Refused == "" && req.Audit == nil && req.KeyOffer == nil {
		// The change is published (its CRL, the member log, the relay's
		// status copy) before the answer: the client's next request reads
		// the copy at once and must see it (StatusCopy.tla PutFor, mutant
		// answer-before-put; two nfltr access allow back to back were
		// refused "run again"). A failure is the next round's, which
		// follows at once (Run); the answer still goes.
		_ = s.publishRound(ctx, now)
	}
	o := mailboxclient.AppendOptions{IdempotencyKey: req.ID, ContentType: "application/json", TTL: answerTTL}
	if req.KeyOffer == nil { // the root's machine waits for an offer's answer, not the one that posted it
		o.To = senderMachine(e.Sender)
	}
	// A machine whose retries were answered while it waited out its
	// back-off holds one answer in the mailbox, the newest
	// (Answers.tla Room). A refused renewal's certificate may be another
	// machine's: it replaces nothing.
	if req.Renew != nil && a.Refused == "" {
		o.ReplaceKey = renewKeyOf(req.Renew.Cert)
	}
	if req.Renew != nil && o.To != "" {
		o.TTL = renewAnswerTTL
	}
	// An audit's answer replaces the one before it of the same log (a
	// machine ships a log's batches one after another, each after the
	// last one's answer): the answers mailbox holds one envelope a log
	// however often its machine posts, so the audit cannot fill it and
	// keep enrolments and renewals unanswered
	// (TestAuditFloodLeavesJoinAndRenewalAnswered).
	if req.Audit != nil && a.Audit != nil {
		o.ReplaceKey = "audit-" + a.Audit.Log
	}
	box := orgpki.AnswersMailbox(s.org)
	if vid := cmp.Or(stampedOrg(e.Sender), crossAsker(req)); vid != "" { // another organisation's request: answered where its account alone reads
		box, o.To = orgpki.VendorAnswersMailbox(s.org, vid), ""
	}
	if err = s.append(ctx, box, data, o); err != nil {
		return f, err
	}
	if g := a.Grant; g != nil && g.VID != "" && g.Cert != nil {
		// An approver signed another organisation's request: the grant and
		// this issuer's certificate go to that organisation's answers,
		// kept until the grant ends. Its machine reads them there
		// (CrossGrants), never in the status.
		grant, err := json.Marshal(orgpki.Answer{ID: g.Request, Cert: g.Cert, Issuer: a.Issuer, Grant: &orgpki.GrantAnswer{Request: g.Request, Serial: g.Serial, Until: g.Until}})
		if err != nil {
			return f, err
		}
		return f, s.append(ctx, orgpki.VendorAnswersMailbox(s.org, g.VID), grant, mailboxclient.AppendOptions{IdempotencyKey: "grant." + g.Serial, ContentType: "application/json", TTL: g.Until.Sub(now)})
	}
	if g := a.Grant; g != nil && g.VID != "" && g.Denied {
		// An approver denied another organisation's request: that
		// organisation is told in its answers (CrossDenied), for as long
		// as an answer is kept.
		denial, err := json.Marshal(orgpki.Answer{ID: g.Request, Grant: &orgpki.GrantAnswer{Request: g.Request, Denied: true}})
		if err != nil {
			return f, err
		}
		return f, s.append(ctx, orgpki.VendorAnswersMailbox(s.org, g.VID), denial, mailboxclient.AppendOptions{IdempotencyKey: "deny." + g.Request, ContentType: "application/json", TTL: answerTTL})
	}
	return f, nil
}

// stampedOrg is the organisation the relay stamped a request's envelope
// with (orgpki.OrgSenderPrefix): the one the sender's relay account
// bound, "" for a machine of this account.
func stampedOrg(sender string) string {
	org, _ := strings.CutPrefix(sender, orgpki.OrgSenderPrefix)
	if org == sender {
		return ""
	}
	return org
}

// wrongOrg refuses a request another relay account sent (stampedOrg)
// unless it is a grant request of that account's own organisation, or its
// giving back: the
// drop box takes nothing else from outside the account, and a vendor
// cannot ask, or be shown to the approver, as another organisation.
func wrongOrg(req orgpki.Request, sender string) string {
	stamp := stampedOrg(sender)
	if stamp == "" {
		return ""
	}
	switch vid := crossAsker(req); {
	case vid == "":
		return "a machine of another relay account sends only a request for access (nfltr access request --org)"
	case vid != stamp:
		return fmt.Sprintf("the request names organisation %s, but the relay received it from the account of organisation %s", vid, stamp)
	}
	return ""
}

// crossAsker is the organisation id of the vendor whose machine's request
// req is (a grant request that names an organisation of its own, or its
// giving back: orgpki crossAsk, GiveBack), "" for every other request.
func crossAsker(req orgpki.Request) string {
	var a orgpki.GrantAct
	if req.Grant == nil || json.Unmarshal(req.Grant.Body, &a) != nil || a.Act != orgpki.GrantAsk && a.Act != orgpki.GrantRevoke || a.VOrg == "" {
		return ""
	}
	vid, err := orgid.VendorOrgID([]byte(a.Genesis), a.VOrg)
	if err != nil {
		return ""
	}
	return vid
}

// answerRefused: the relay refused this answer itself (not valid, too
// large), not every answer for now (the mailbox full, a rate limit, the
// issuer's credential, a server error).
func answerRefused(err error) bool {
	e, ok := errors.AsType[*mailboxclient.Error](err)
	return ok && (e.HTTPStatus == http.StatusBadRequest || e.HTTPStatus == http.StatusRequestEntityTooLarge) &&
		e.Reason != mailboxclient.ReasonMailboxFull && e.Reason != mailboxclient.ReasonLimitExceeded
}

// spoolDir: answers decided and not yet acknowledged, in the issuer
// directory.
const spoolDir = "answers"

// wrongMachine is the refusal of an enrolment whose token's name is not
// the account machine name of the machine the relay says posted it
// (the strict rule): the certificate's name would route to another machine, or to
// none, and a client dialling <machine>.<agent> would be refused (exit 7).
// It is decided before the token is redeemed. The relay's word decides
// nothing the models protect: it can only refuse, as it can by not
// carrying the request.
func (s *service) wrongMachine(ctx context.Context, req orgpki.Request, sender string) (string, error) {
	if r := req.Renew; r != nil && r.MachineID != "" && senderMachine(sender) != r.MachineID {
		return fmt.Sprintf("a move to relay machine %s posted by %s: only that machine asks to move a name to it", r.MachineID, cmp.Or(sender, "unknown")), nil
	}
	if e := req.Enrol; e != nil && e.MachineID != "" && senderMachine(sender) != e.MachineID { // Join.tla Relabel
		return fmt.Sprintf("an enrolment stating relay machine %s posted by %s: only that machine states its id", e.MachineID, cmp.Or(sender, "unknown")), nil
	}
	if req.Enrol == nil || s.MachineOf == nil {
		return "", nil
	}
	var name string
	if err := s.with(func(iss *orgpki.Issuer, _ *orgissuer.Store) error {
		name = iss.TokenName(req.Enrol.TokenID)
		return nil
	}); err != nil || name == "" {
		return "", err
	}
	id, err := s.MachineOf(ctx, name)
	if err != nil {
		return "", err
	}
	from := senderMachine(sender)
	if id == "" {
		return fmt.Sprintf("the token is for %s, but the account has no machine named %s, and machine %s posted the request: an organisation machine's name is its account machine's name; give this machine a key of its own named %s (one key per machine), or make a new token for this machine's own name (nfltr machines lists them)", name, name, cmp.Or(from, sender, "unknown"), name), nil
	}
	if from != id {
		return fmt.Sprintf("the token is for %s, machine %s of the account, but machine %s posted the request: enrol each machine under its name in the account (nfltr machines lists them); make a new token, for %s to join on %s or for this machine's own name", name, id, cmp.Or(from, sender, "unknown"), name, name), nil
	}
	return "", nil
}

// movePolicy admits moving a name to a relay machine id when that id is
// the issuer's account machine of that name (MachineOf; Enrol.tla Move,
// MoveOnlyOwnAccount): the default for the account that holds the
// issuer. nil (no MachineOf): only a rebind token moves a name.
func (s *service) movePolicy(ctx context.Context) orgpki.MovePolicy {
	if s.MachineOf == nil {
		return nil
	}
	return func(name, id string) error {
		got, err := s.MachineOf(ctx, name)
		switch {
		case err != nil:
			return err
		case got != id:
			return fmt.Errorf("the issuer's relay account has no machine %s named %s", id, name)
		}
		return nil
	}
}

// senderMachine is the machine id of a mailbox sender the relay asserts
// (m-<id> or m-<id>-<agent>), "" for another kind.
func senderMachine(sender string) string {
	rest, ok := strings.CutPrefix(sender, "m-")
	if !ok {
		return ""
	}
	id, _, _ := strings.Cut(rest, "-")
	return "m-" + id
}

// decide answers req under the directory's lock; refuse, when set, is the
// answer's refusal (nothing is redeemed).
func (s *service) decide(ctx context.Context, req orgpki.Request, refuse string, now time.Time) ([]byte, error) {
	a := orgpki.Answer{ID: req.ID}
	if refuse != "" {
		a.Refused = refuse
		return json.Marshal(a)
	}
	if req.KeyOffer != nil { // a passkey offered to the root: handed on, nothing checked or kept (the root checks its MAC)
		if a.KeyOffer = req.KeyOffer; !req.KeyOffer.Valid() {
			a.KeyOffer, a.Refused = nil, "not a passkey offer"
		}
		return json.Marshal(a)
	}
	err := s.with(func(iss *orgpki.Issuer, st *orgissuer.Store) error {
		var der []byte
		var err error
		switch {
		case req.Order != nil: // the root's order (OrgDash.tla Apply, GroupMirror.tla Move): no certificate
			switch o, err := iss.ApplyOrder(*req.Order, now); {
			case err != nil:
				a.Refused = err.Error()
			case o.Act == orgpki.ActMoveOrder:
				a.Moved = o.Name
			default:
				a.Revoked = o.Name
			}
			return nil
		case req.Policy != nil: // the root's access policy (GroupMirror.tla RuleApply): no certificate
			if a.Policy, err = iss.TakePolicy(*req.Policy, now); err != nil {
				a.Refused = err.Error()
			}
			return nil
		case req.Grant != nil: // a grant act (Grant.tla Request, Sign, Deny, Revoke): the grant rides the status
			r, err := iss.ApplyGrant(*req.Grant, now)
			if err != nil {
				a.Refused = err.Error()
			} else {
				a.Grant = &r
				if r.Cert != nil { // another organisation's grant: its holder presents the issuer beside it
					a.Issuer = iss.Cert().Raw
				}
			}
			return nil
		case req.Audit != nil: // a machine's session audit lines (audit.go): no certificate
			r, err := takeAudit(s.Dir, iss, *req.Audit, now)
			if err != nil {
				a.Refused = err.Error()
			} else {
				a.Audit = &r
			}
			return nil
		case req.People != nil: // the root's or an admin's act on the roster (People.tla): no certificate
			r, err := iss.ApplyPeople(*req.People, now)
			if err != nil {
				a.Refused, a.Already = err.Error(), errors.Is(err, orgpki.ErrAlready)
			}
			if r.Person != "" {
				a.Removal = &r
			}
			a.Log = iss.LogHead() // how far the asker reads the log before it says the act is done (RoleChange.tla Check)
			return nil
		case req.IssuerRenewal != nil: // the root's renewal (OrgDash.tla Apply): InstallRenewal refuses an old one
			if err := iss.InstallRenewal(*req.IssuerRenewal, now); err != nil {
				a.Refused = err.Error()
				return nil
			}
			a.Issuer = iss.Cert().Raw
			if req.IssuerRenewal.Issuers != nil {
				return st.TakeIssuers(iss.Root(), req.IssuerRenewal.Issuers)
			}
			return nil
		case req.Checkpoint != nil: // a checkpoint the root or an admin signed: carried, never signed
			took, err := iss.TakeCheckpointAt(req.Checkpoint.Line, now)
			if err != nil {
				a.Refused = err.Error()
				return nil
			}
			if took {
				return st.WriteCheckpoint(req.Checkpoint.Line)
			}
			return nil
		case req.Log != nil: // an entry of the member log, any signer's: appended only on its head (GroupIssuer.tla AppendEntry)
			r, err := iss.AppendLog(req.Log.Line, now)
			if err != nil {
				a.Refused = err.Error()
			}
			a.Log = &r
			return nil
		case req.Enrol != nil && req.Enrol.Entry != nil: // a join's or redeem's entry (People.tla AppendJoin, AppendRedeem)
			iss.SetMovePolicy(s.movePolicy(ctx)) // binds the join's stated id (Join.tla Issue)
			var r orgpki.LogAnswer
			der, r, err = iss.EnrolByLog(*req.Enrol, now)
			a.Log = &r
		case req.Enrol != nil:
			iss.SetMovePolicy(s.movePolicy(ctx)) // binds the join's stated id (Join.tla Issue)
			der, err = iss.Enrol(*req.Enrol, now)
		case req.Renew != nil:
			iss.SetMovePolicy(s.movePolicy(ctx))
			der, err = iss.Renew(*req.Renew, now)
		case req.SignIn != nil:
			// ponytail: fetches the IdP's keys (once per IdP, cached) under the directory's lock
			var r orgpki.LogAnswer
			if der, r, err = iss.EnrolSignIn(ctx, *req.SignIn, now); req.SignIn.Entry != nil {
				a.Log = &r // a join entry's: signed on an older head, the newer entries (JoinSignIn signs again)
			}
		default:
			err = errors.New("neither an enrolment, a renewal, a sign-in, an order, a people act, a grant act nor the root's renewal")
		}
		if err != nil {
			a.Refused, a.SignInEnded = err.Error(), errors.Is(err, orgpki.ErrSignInEnded)
			return nil
		}
		a.Cert, a.Issuer = der, iss.Cert().Raw
		if req.Enrol != nil && req.Enrol.Entry == nil {
			a.TokenMAC = iss.AnswerMAC(req.Enrol.TokenID, der, a.Issuer) // Join.tla JoinedByIssuer
		}
		members := iss.MemberLog()
		if req.Renew != nil || req.ReadsLog && len(bytes.Join(members, nil)) > cmp.Or(s.answerLog, answerLogBytes) { // the head: the machine reads the log in its mailbox
			a.Log = cmp.Or(a.Log, iss.LogHead())
		} else {
			a.MemberLog = members           // the machine's log.jsonl: what admits it (orgmachine)
			a.Checkpoint = iss.Checkpoint() // its checkpoint file: without one it admits no one
		}
		// The host certificate (nfltr cat serve --ssh) restates the certificate
		// just logged, so it is never refused; only a failed random read
		// errs, as the certificate's own signature would.
		if a.HostCert, err = iss.HostCert(der, now); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(a)
}

// relayOlder is whether the relay holds less than it acknowledged to this
// service: the last number of a mailbox is below one it gave an append here
// (spec/RelayRestored.tla Older). Only a store put back from an older copy
// gives that, seen or not: a failed read is no part of it. The numbers of
// every mailbox the service writes are compared, the answers' too: a log
// published after the copy leaves the CRL's as it was, and a request
// answered after it may have changed nothing published. A relay that does
// not answer says nothing. A mailbox it does not name was made after the
// copy: older too, but said once until it is named again, so a relay that
// never names one is not put again every round.
func (s *service) relayOlder(ctx context.Context) bool {
	l, ok := s.Mailbox.(MailboxSeqs)
	if !ok || len(s.seqs) == 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, serveWait)
	defer cancel()
	last, err := l.LastSeqs(ctx, "org."+s.org+".")
	if err != nil {
		return false
	}
	for box, seq := range s.seqs {
		n, named := last[box]
		missed := s.unnamed[box]
		s.unnamed[box] = !named
		if n < seq && !missed {
			return true
		}
	}
	return false
}

// forget has the next round put everything published again
// (spec/RelayRestored.tla Check, mutant status-only): nothing is believed
// to be on the relay.
func (s *service) forget() {
	s.pubRoot, s.pubCRL, s.pubCRLIssuer, s.pubLog = nil, nil, nil, nil
	s.copyCRL, s.copyAt = nil, time.Time{}
	s.copyStatus, s.copyStatusAt = nil, time.Time{}
}

// publishRound is maintain with its OrgHolds trace line (a round's, or
// one after a request changed the issuer's state: answer).
func (s *service) publishRound(ctx context.Context, now time.Time) error {
	s.pubs = -1
	err := s.maintain(ctx, now)
	if s.serving && s.pubs >= 0 {
		traceHoldWrite(s.org, s.Dir, s.pubs)
	}
	return err
}

// crlAhead: a CRL dated more than this after the issuer's clock was signed
// while the clock ran ahead. The next is signed at once: members that took
// it admit no one until they hold a newer one (orgid.Verifier.KeepCRL).
const crlAhead = time.Minute

// maintain signs a CRL when none is current (none yet, one orgpki.CRLEvery
// old, one dated ahead, one from before signFrom, or signed by another issuer than the current: a rotation),
// then publishes the root and the CRL the relay does not hold.
func (s *service) maintain(ctx context.Context, now time.Time) error {
	var root, rec, crl, issuer, issuers []byte
	var members [][]byte
	var cp []byte // the checkpoint carried
	var rootCert *x509.Certificate
	var crlErr error // ErrIssuerExpired: the root is still published
	err := s.with(func(iss *orgpki.Issuer, st *orgissuer.Store) error {
		if err := iss.FollowLog(now); err != nil { // an entry a stop left half done, before the CRL that lists it
			return err
		}
		der, err := st.ReadCRL()
		if err != nil {
			return err
		}
		_, next := iss.LastCRL()
		if der == nil || iss.CRLDue() || next.Sub(now) <= orgpki.CRLLife-orgpki.CRLEvery || next.Sub(now) > orgpki.CRLLife+crlAhead || next.Add(-orgpki.CRLLife).Before(s.signFrom.Truncate(time.Second)) || !signedBy(der, iss.Cert()) {
			der, err = iss.CRL(now)
			switch {
			case errors.Is(err, orgpki.ErrIssuerExpired):
				crlErr = fmt.Errorf("CRL: %w", err)
			case err != nil:
				return err
			default:
				if err := st.WriteCRL(der, iss.Cert()); err != nil {
					return err
				}
			}
		}
		if issuers, err = st.ReadIssuers(); err != nil {
			return err
		}
		rootCert, root, rec, crl, issuer = iss.Root(), iss.Root().Raw, iss.Recovery().Raw, der, iss.Cert().Raw
		members, cp = iss.MemberLog(), iss.Checkpoint()
		traceRead(s.Dir, der) // under the lock (RevokePush.tla Read)
		if s.serving {
			traceHold("read", s.org, s.Dir)
		}
		s.pubs = 0
		return nil
	})
	if err != nil {
		return err
	}
	if crlErr == nil {
		s.putCopy(ctx, crl, issuer, now) // before the mailbox: its outage must not hold the copy back
	}
	// Its error is returned last: with the mailbox service down the status
	// still goes to the relay's copy (TestServicePutsItsStatusAgainWhenTheRelayIsBack).
	rootErr := s.publishRoot(ctx, rootCert, root, rec, issuers, members, now)
	logErr := s.publishLog(ctx, members, cp, now) // returned last: a log the relay does not take must not hold back the CRL
	s.putStatus(ctx, now, s.relayLost)            // at once when the relay is back (GroupMirror.tla Reput); a new CRL changes the status (its CRL), so it is put with it (Sign)
	if crlErr != nil {
		return cmp.Or(rootErr, crlErr)
	}
	if !bytes.Equal(crl, s.pubCRL) || !bytes.Equal(issuer, s.pubCRLIssuer) {
		if err := s.publish(ctx, orgid.CRLMailbox(s.org), orgid.CRLMessage{CRL: crl, Issuer: issuer}); err != nil {
			return fmt.Errorf("CRL: %w", err)
		}
		s.pubs++
		tracePublish(s.Dir, crl)
		s.pubCRL, s.pubCRLIssuer = crl, issuer
	}
	return cmp.Or(rootErr, logErr)
}

// publishRoot publishes the root, its recovery and its CRL of issuers when
// the relay does not hold them, or has for rootEvery.
func (s *service) publishRoot(ctx context.Context, rootCert *x509.Certificate, root, rec, issuers []byte, members [][]byte, now time.Time) error {
	// The rotation's record beside the root: another organisation's
	// machines follow the root by it (PartnerRoot.tla Deliver). It is part
	// of what a change is: the rotate entry may be written after the root.
	record := orgpki.RecordOfLog(members)
	var recBytes []byte
	if record != nil {
		recBytes = slices.Concat(record.Bytes(), rec) // a recovery key's certificate changes with its entry
	}
	if pub := slices.Concat(root, issuers, recBytes); !bytes.Equal(pub, s.pubRoot) || now.Sub(s.pubRootAt) >= rootEvery {
		// The owner's machine may have published a newer CRL of issuers
		// itself (a revoke this issuer did not publish): kept, not
		// overwritten.
		data, err := latest(ctx, s.Mailbox, orgpki.RootMailbox(s.org), 0)
		if err != nil { // a read that fails (EOF) publishes nothing: it saw no newer one
			return fmt.Errorf("root: %w", err)
		}
		if newerIssuers(data, rootCert, issuers) != nil {
			err := s.with(func(_ *orgpki.Issuer, st *orgissuer.Store) error {
				held, err := st.ReadIssuers()
				if n := newerIssuers(data, rootCert, held); err == nil && n != nil {
					issuers, err = n, st.WriteIssuers(n)
				}
				return err
			})
			if err != nil {
				return err
			}
		}
		if err := s.publish(ctx, orgpki.RootMailbox(s.org), orgpki.RootMessage{Root: root, Recovery: rec, Issuers: issuers, Record: record}); err != nil {
			return fmt.Errorf("root: %w", err)
		}
		s.pubs++
		s.pubRoot, s.pubRootAt = slices.Concat(root, issuers, recBytes), now
	}
	return nil
}

// pubSegment is a message of the member log the relay holds, and since when.
type pubSegment struct {
	content []byte
	at      time.Time
}

// publishLog publishes the messages of the member log (orgpki.LogSegments)
// that changed, or that the relay has held for rootEvery: it keeps a
// message 7 days at most, and a full segment never changes again. The first is
// "current", as the whole log's one message always was.
func (s *service) publishLog(ctx context.Context, members [][]byte, cp []byte, now time.Time) error {
	if members == nil {
		return nil
	}
	for i, m := range orgpki.LogSegments(members, cp, cmp.Or(s.segment, orgpki.LogSegmentBytes)) {
		key := "current"
		if i > 0 {
			key = "seg-" + strconv.Itoa(i)
		}
		content := slices.Concat(bytes.Join(m.Lines, []byte("\n")), []byte("\n"), m.Checkpoint)
		if held := s.pubLog[key]; bytes.Equal(content, held.content) && now.Sub(held.at) < rootEvery {
			continue
		}
		if err := s.publishAs(ctx, orgpki.MemberLogMailbox(s.org), key, m); err != nil {
			return fmt.Errorf("member log: %w", err)
		}
		s.pubs++
		if s.pubLog == nil {
			s.pubLog = map[string]pubSegment{}
		}
		s.pubLog[key] = pubSegment{content, now}
	}
	return nil
}

// newerIssuers is the root's CRL of issuers in a RootMessage payload when
// root signed it and its Number is above held's (nil held: any); nil
// otherwise. The relay can forge none of it: it is the root's signature.
func newerIssuers(payload []byte, root *x509.Certificate, held []byte) []byte {
	var rm orgpki.RootMessage
	if json.Unmarshal(payload, &rm) != nil {
		return nil
	}
	n := issuersNumber(rm.Issuers, root)
	if h := issuersNumber(held, root); n == nil || (h != nil && n.Cmp(h) <= 0) {
		return nil
	}
	return rm.Issuers
}

// issuersNumber is the Number of der, a CRL of issuers root signed; nil
// when it is not one.
func issuersNumber(der []byte, root *x509.Certificate) *big.Int {
	if der == nil {
		return nil
	}
	c, err := x509.ParseRevocationList(der)
	if err != nil || c.CheckSignatureFrom(root) != nil {
		return nil
	}
	return c.Number
}

func signedBy(crl []byte, issuer *x509.Certificate) bool {
	c, err := x509.ParseRevocationList(crl)
	return err == nil && c.CheckSignatureFrom(issuer) == nil
}

// putCopy puts the CRL on the relay's copy when the Mailbox keeps one,
// when it changed or copyEvery passed since the last attempt (a refusal is
// tried again then: a relay without the copy is not asked every round). A
// failure is logged; the mailbox's publish and its alarm are unchanged.
func (s *service) putCopy(ctx context.Context, crl, issuer []byte, now time.Time) {
	w, ok := s.Mailbox.(CRLCopyWriter)
	if !ok || (bytes.Equal(crl, s.copyCRL) && now.Sub(s.copyAt) < copyEvery) {
		return
	}
	s.copyCRL, s.copyAt = crl, now
	tracePut(s.Dir, crl) // before the put: a member's read may follow it at once
	msg := orgid.CRLMessage{CRL: crl, Issuer: issuer}
	data, err := json.Marshal(msg)
	if err == nil && len(data) > cmp.Or(s.copyMost, orgid.MaxCRLCopy) { // FULL: never cut, never the older list with no word of it (CrlCarriers.tla FullFrom)
		s.Logger.Warn("org issuer: the list of what is revoked is too long for the relay's own copy: the copy says so, and members read the mailbox", "bytes", len(data), "most", orgid.MaxCRLCopy)
		var mark orgid.SignedCRLMark
		if err = s.with(func(iss *orgpki.Issuer, _ *orgissuer.Store) (err error) { mark, err = iss.CRLMark(crl); return err }); err == nil {
			data, err = json.Marshal(orgid.CRLMessage{Issuer: issuer, Incomplete: &mark})
		}
	}
	if err == nil {
		err = resending(ctx, serveWait, func(ctx context.Context) error { return w.PutOrgCRL(ctx, s.org, data) })
	}
	if err != nil && ctx.Err() == nil {
		s.Logger.Warn("org issuer: the relay's copy of the CRL not kept (tried again within "+copyEvery.String()+"; members still read the mailbox)", "error", err)
	}
}

// putStatus puts the issuer's signed status on the relay's copy when the
// Mailbox keeps one, when it changed (its At aside: a new CRL is a change),
// statusEvery passed or force (the relay was unreachable: its copy, held in
// process memory, may be gone; mutant no-reput-on-reconnect). A failure is logged (a relay that holds another
// organisation for this account refuses it: one organisation per
// account).
func (s *service) putStatus(ctx context.Context, now time.Time, force bool) {
	w, ok := s.Mailbox.(StatusCopyWriter)
	if !ok {
		return
	}
	var st orgpki.SignedStatus
	err := s.with(func(iss *orgpki.Issuer, _ *orgissuer.Store) (err error) {
		st, err = iss.SignedStatus(now)
		return err
	})
	s.signFailed(now, err)
	key := statusContent(st.Body)
	if err != nil || (!force && bytes.Equal(key, s.copyStatus) && now.Sub(s.copyStatusAt) < statusEvery) {
		return
	}
	s.copyStatus, s.copyStatusAt = key, now
	data, err := json.Marshal(st)
	if err == nil {
		err = resending(ctx, serveWait, func(ctx context.Context) error { return w.PutOrgStatus(ctx, s.org, data) })
	}
	if err == nil {
		s.relayLost = false
	}
	if err != nil && ctx.Err() == nil {
		s.Logger.Warn("org issuer: the relay's copy of the organisation status not kept (tried again within "+statusEvery.String()+")", "error", err)
	}
}

// signWarn: a run of failed status signatures this long is logged as a
// warning: members keep only the status the issuer last signed, so their
// access rules lapse unless it signs again.
const signWarn = 2 * time.Minute

// signFailed tracks putStatus's runs of failed signatures (err non-nil):
// one warning once a run lasts signWarn, one line when it ends.
func (s *service) signFailed(now time.Time, err error) {
	switch {
	case err == nil:
		if s.signWarned {
			s.Logger.Info("org issuer: signs the organisation status again", "failing_since", s.signFailingSince)
		}
		s.signFailingSince, s.signWarned = time.Time{}, false
	case s.signFailingSince.IsZero():
		s.signFailingSince = now
	case !s.signWarned && now.Sub(s.signFailingSince) >= signWarn:
		s.signWarned = true
		s.Logger.Warn("org issuer: the organisation status not signed for "+signWarn.String()+" (members' access rules lapse unless it signs again)", "failing_since", s.signFailingSince, "error", err)
	}
}

// checkPublishedHead holds the log, before the first round, to the head
// of the status the relay holds (orgpki.Issuer.CheckPublishedHead): a log
// that lost lines at its tail (a disk rolled back) does not serve, so its
// lower CRL Numbers and undone revocations never go out. A relay without the copy, or one that cannot be read now,
// is no evidence: the service starts.
func (s *service) checkPublishedHead(ctx context.Context) error {
	sc, ok := s.Mailbox.(orgid.StatusCopy)
	if !ok {
		return nil
	}
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	msg, err := sc.OrgStatus(rctx, s.org)
	if err != nil || msg == nil {
		return nil
	}
	err = s.with(func(iss *orgpki.Issuer, _ *orgissuer.Store) error { return iss.CheckPublishedHead(msg) })
	if errors.Is(err, orgpki.ErrTruncated) {
		s.Logger.Error("org issuer: LOG TRUNCATED: not serving", "error", err)
	}
	return err
}

// statusContent is a status body without its At: what changed means.
func statusContent(body []byte) []byte {
	var st orgpki.Status
	if json.Unmarshal(body, &st) != nil {
		return nil
	}
	st.At = time.Time{}
	b, _ := json.Marshal(st)
	return b
}

// publish keeps msg as mailbox's one message (replace key); the append
// wakes the mailbox's long-polls.
func (s *service) publish(ctx context.Context, mailbox string, msg any) error {
	return s.publishAs(ctx, mailbox, "current", msg)
}

// publishAs is publish with msg the one message under key.
func (s *service) publishAs(ctx context.Context, mailbox, key string, msg any) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return s.append(ctx, mailbox, data, mailboxclient.AppendOptions{ReplaceKey: key, ContentType: "application/json"})
}

// append posts data to box, again while the relay answers 502, 503 or 504
// (draining, restarting), for at most serveWait (resending). Every
// issuer post carries an idempotency key or a replace key: a resend of a
// post the relay took is a duplicate, not a second answer.
func (s *service) append(ctx context.Context, box string, data []byte, o mailboxclient.AppendOptions) error {
	return resending(ctx, serveWait, func(ctx context.Context) error {
		a, err := s.Mailbox.Append(ctx, box, data, o)
		if err == nil && s.seqs != nil {
			s.seqs[box] = max(s.seqs[box], a.Seq)
		}
		return err
	})
}
