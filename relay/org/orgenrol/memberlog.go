// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

// The member log over the relay: the
// issuer publishes its chain in orgpki.MemberLogMailbox and appends a
// signer's entry only on its head (orgpki.Issuer.AppendLog); a signer
// whose copy is behind is answered with the newer entries, takes them
// and signs again (People.tla Stale, MemberLog.tla StaleSign).

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// moved reports whether merging a stale answer's newer entries moved l's
// head on from (prev, n). The catch-ups of one append are bounded by that
// progress, not a count: each stale answer carries the entries other
// signers appended first, so among N signers at once each signs at most N
// times, and an answer that moves nothing ends the append (20 machines redeeming at once outran a bound of 5).
func moved(l *orglog.Log, prev string, n uint64) bool {
	p, m := l.Head()
	return p != prev || m != n
}

// ReadLog is the member log's chain the issuer last published, pinned to
// root (its genesis names root, or the chain rotated to it): the relay can
// withhold it, not forge it. nil and no error when none is published.
func ReadLog(ctx context.Context, mb Mailbox, orgID string, root crypto.PublicKey, wait time.Duration) (*orglog.Log, error) {
	l, _, err := ReadLogCheckpoint(ctx, mb, orgID, root, wait)
	return l, err
}

// ReadLogCheckpoint is ReadLog and the checkpoint the issuer carries with
// it (nil: none), for orgid.Verifier.TakeCheckpoint.
func ReadLogCheckpoint(ctx context.Context, mb Mailbox, orgID string, root crypto.PublicKey, wait time.Duration) (*orglog.Log, []byte, error) {
	m, err := PulledLog(ctx, mb, orgID, wait)
	if err != nil || m.Lines == nil {
		return nil, nil, err
	}
	l, err := orgpki.PinMemberLog(root, m.Lines)
	return l, m.Checkpoint, err
}

// PulledLog is the member log the issuer last published, as the relay holds
// it, unchecked: its reader pins it. nil Lines: none is published.
func PulledLog(ctx context.Context, mb Mailbox, orgID string, wait time.Duration) (orgpki.LogMessage, error) {
	envs, _, err := member(mb).Pull(ctx, orgpki.MemberLogMailbox(orgID), 0, 0, wait)
	if err != nil {
		return orgpki.LogMessage{}, err
	}
	return joinLog(envs)
}

func joinLog(envs []mailboxmsg.Envelope) (orgpki.LogMessage, error) {
	payloads := make([][]byte, len(envs))
	for i, e := range envs {
		payloads[i] = e.Payload
	}
	return orgpki.JoinLog(payloads...)
}

// logPoll is the wait between two reads for an entry the relay does not
// hold yet.
const logPoll = time.Second

// fillLog gives a, an enrolment's answer that names the member log's head
// alone (a long log's: Request.ReadsLog), the log and its checkpoint from the relay, once
// it reaches that head: the issuer publishes it before it answers. An
// answer that carries the log, or a refusal, is
// unchanged. root pins the log (ReadLog): the relay can withhold an entry,
// never forge one.
func fillLog(ctx context.Context, mb Mailbox, orgID string, root crypto.PublicKey, a *orgpki.Answer) error {
	if a.Cert == nil || a.MemberLog != nil || a.Log == nil {
		return nil
	}
	for {
		l, cp, err := ReadLogCheckpoint(ctx, mb, orgID, root, 0)
		if err == nil && l != nil {
			if _, n := l.Head(); n >= a.Log.N {
				a.MemberLog, a.Checkpoint = l.Chain(), cp
				return nil
			}
		}
		if sleepCtx(ctx, logPoll); ctx.Err() != nil {
			return fmt.Errorf("enrolled, and the relay does not hold the member log up to entry %d yet (%w); run it again", a.Log.N, cmp.Or(err, ctx.Err()))
		}
	}
}

// SendLog posts one entry for the issuer to append and waits for its
// answer (orgpki.LogAnswer); a refusal is an error (orglog.ErrStale when
// the entry was signed on another head: the answer carries the newer
// entries).
func SendLog(ctx context.Context, mb Mailbox, orgID string, line []byte, wait time.Duration) (orgpki.LogAnswer, error) {
	a, err := exchange(ctx, mb, orgID, orgpki.Request{ID: randomID(), Log: &orgpki.LogAppend{Line: line}}, wait)
	var la orgpki.LogAnswer
	if a.Log != nil {
		la = *a.Log
	}
	if err != nil && a.Refused == "" {
		return la, err
	}
	if a.Refused != "" {
		if !la.Appended && len(la.Newer) > 0 {
			return la, fmt.Errorf("%w: %s", orglog.ErrStale, a.Refused)
		}
		return la, fmt.Errorf("%w: %s", orgpki.ErrRefused, a.Refused)
	}
	return la, nil
}

// SendCheckpoint posts a checkpoint the root or an admin signed
// (orglog.SignCheckpoint) for the issuer to carry: in
// the member log's mailbox and in every enrolment's answer. A refusal is
// an error; an older one than the issuer's is taken as sent.
func SendCheckpoint(ctx context.Context, mb Mailbox, orgID string, line []byte, wait time.Duration) error {
	a, err := exchange(ctx, mb, orgID, orgpki.Request{ID: randomID(), Checkpoint: &orgpki.CheckpointPost{Line: line}}, wait)
	if err != nil && a.Refused == "" {
		return err
	}
	if a.Refused != "" {
		return fmt.Errorf("%w: %s", orgpki.ErrRefused, a.Refused)
	}
	return nil
}

// Append signs an entry on the head of l (sign: the signer's entry on
// prev at n) and has the issuer append it; a stale answer's newer
// entries are merged into l and the entry signed again on the new head
// ("the log moved, approve again": sign may prompt). l is the caller's
// pinned copy (ReadLog), brought up to the issuer's head.
func Append(ctx context.Context, mb Mailbox, orgID string, l *orglog.Log, sign func(prev string, n uint64) ([]byte, error), wait time.Duration) error {
	for {
		prev, n := l.Head()
		line, err := sign(prev, n)
		if err != nil {
			return err
		}
		a, err := SendLog(ctx, mb, orgID, line, wait)
		if errors.Is(err, orglog.ErrStale) {
			if err := l.Merge(a.Newer...); err != nil {
				return fmt.Errorf("the issuer's newer entries: %w", err)
			}
			if moved(l, prev, n) {
				continue
			}
		}
		if err != nil {
			return err
		}
		return l.Merge(line)
	}
}

// JoinByCode enrols this machine into dir as name by an add code: the
// code's one-shot key signs a redeem entry of the machine's new key on
// the head of the log the issuer published (pinned to the organisation's
// root, checked against pins), the issuer appends it and certifies that
// key (orgpki.Issuer.EnrolByLog); a stale head is caught up and signed
// again. The machine keeps the log the answer carries (LogFile): what
// admits it. Run again, it asks again with the same key (JoinKeyFile).
func JoinByCode(ctx context.Context, mb Mailbox, dir string, pins Pins, orgID string, code ed25519.PrivateKey, name string, wait time.Duration, now func() time.Time) (Joined, error) {
	return JoinByCodeReviewed(ctx, mb, dir, pins, orgID, code, name, nil, wait, now)
}

// codePolls is how many times JoinByCodeReviewed reads the member log
// again while the issuer has not yet published the code's entry.
const codePolls = 5

// JoinByCodeReviewed is JoinByCode after a look at what the code makes of
// this machine, before the code's key signs anything: the code's entry is
// read from the member log the issuer published (pinned to the root), a
// name outside the names it signed is refused there (an *orglog.CodeError,
// as is a code spent, cancelled or stopped), and review is asked with the
// signed scope; only on its nil the redeem is signed. A code the
// published log does not hold is refused: nothing is signed for a scope
// this machine cannot read. A nil review joins as JoinByCode does.
func JoinByCodeReviewed(ctx context.Context, mb Mailbox, dir string, pins Pins, orgID string, code ed25519.PrivateKey, name string, review func(orglog.CodeInfo) error, wait time.Duration, now func() time.Time) (Joined, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	ver, root, rm, cm, err := trust(ctx, mb, orgID, pins, time.Time{}, wait, now)
	if err != nil {
		return Joined{}, err
	}
	l, err := ReadLog(ctx, mb, orgID, root.PublicKey, min(pollWait, wait))
	if err != nil {
		return Joined{}, err
	}
	if l == nil {
		return Joined{}, errors.New("the issuer has published no member log: the code cannot be redeemed (the relay withholds it, or the issuer is not serving)")
	}
	codeID, err := orglog.KeyID(code.Public())
	if err != nil {
		return Joined{}, err
	}
	if review != nil {
		for try := 1; ; try++ {
			if _, ok := l.State().Code(codeID); ok || try == codePolls {
				break
			}
			select {
			case <-ctx.Done():
				return Joined{}, ctx.Err()
			case <-time.After(pairPoll):
			}
			if newer, err := ReadLog(ctx, mb, orgID, root.PublicKey, min(pollWait, wait)); err == nil && newer != nil {
				l = newer
			}
		}
		if err := l.State().CheckRedeem(codeID, name); err != nil { // SCOPE: the signed entry decides, before the code's key signs
			return Joined{}, err
		}
		info, _ := l.State().Code(codeID)
		if err := review(info); err != nil {
			return Joined{}, err
		}
	}
	reqID := randomID()
	key, _, err := joinKey(dir, "Code", codeID, reqID)
	if err != nil {
		return Joined{}, err
	}
	csr, err := csrOf(key)
	if err != nil {
		return Joined{}, err
	}
	mk, err := orglog.EncodeKey(key.Public())
	if err != nil {
		return Joined{}, err
	}
	org := orgpki.LogID(l)
	var a orgpki.Answer
	var entry []byte // the redeem the issuer answered: what its sealed key is signed with
	for {
		prev, n := l.Head()
		e, err := orgpki.SignLogEntry(code, org, prev, n, orglog.OpRedeem, orglog.Redeem{Key: mk, Machine: name}, now())
		if err != nil {
			return Joined{}, err
		}
		entry = e
		a, err = exchange(ctx, mb, orgID, orgpki.Request{ID: randomID(), ReadsLog: true, Enrol: &orgpki.EnrolRequest{CSR: csr, Entry: entry, MachineID: pins.MachineID}}, min(AnswerWait, wait))
		if a.Refused != "" && a.Log != nil && !a.Log.Appended && len(a.Log.Newer) > 0 {
			if err := l.Merge(a.Log.Newer...); err != nil {
				return Joined{}, fmt.Errorf("the issuer's newer entries: %w", err)
			}
			if !moved(l, prev, n) { // stale with nothing newer: the key stays for a retry
				return Joined{}, fmt.Errorf("%w: %s; try again", orglog.ErrStale, a.Refused)
			}
			continue
		}
		if a.Refused != "" {
			_ = os.Remove(filepath.Join(dir, JoinKeyFile)) // refused: the code answers this key no more
			return Joined{}, fmt.Errorf("%w: %s", orgpki.ErrRefused, a.Refused)
		}
		if err != nil {
			return Joined{}, err
		}
		break
	}
	if err := fillLog(ctx, mb, orgID, root.PublicKey, &a); err != nil {
		return Joined{}, err
	}
	jd, err := installJoin(dir, ver, rm, cm, a, key, name, now())
	if err != nil {
		return Joined{}, err
	}
	_ = os.Remove(filepath.Join(dir, JoinKeyFile)) // installed: the machine's key now
	return jd, nil
}

// installJoin checks an enrolment's answer a (for key, as name, under the
// log the answer carries, or fillLog gave it) and installs it into dir.
func installJoin(dir string, ver *orgid.Verifier, rm orgpki.RootMessage, cm orgid.CRLMessage, a orgpki.Answer, key ed25519.PrivateKey, name string, now time.Time) (Joined, error) {
	if _, err := ver.TakeLog(a.MemberLog); err != nil { // what the machine will hold: it must admit the key
		return Joined{}, fmt.Errorf("the answer's member log: %w", err)
	}
	if err := orgmachine.Checked(ver, a.Cert, a.Issuer, a.HostCert, key, name, now); err != nil {
		return Joined{}, fmt.Errorf("the answer: %w", err)
	}
	if err := orgmachine.WriteFiles(dir, orgmachine.Enrolment{Root: rm.Root, Recovery: rm.Recovery, Cert: a.Cert, Issuer: a.Issuer, HostCert: a.HostCert, CRL: cm.CRL, Issuers: rm.Issuers, Key: key, Log: a.MemberLog, Checkpoint: a.Checkpoint}); err != nil {
		return Joined{}, err
	}
	var jd Joined
	var err error
	jd.Cert, err = x509.ParseCertificate(a.Cert)
	return jd, err
}

// pairNext ends every JoinByPair refusal: the computer is not joined and
// a fresh QR is the way on.
const pairNext = "not joined. For a fresh QR: nfltr up"

// pairPoll is how often JoinByPair reads the member log again while the
// issuer has not yet published the bundle's entry.
const pairPoll = time.Second

// JoinByPair enrols this machine into dir by a phone's pair entry
// (relay-core core/pair and spec/PairQr.tla): the member log the issuer
// published (pinned to the organisation's root, checked against pins: the
// BUNDLE's fingerprints) holds at pos an OpPair whose act names key (the
// machine key the QR named) and the QR session sid, and the log admits
// that key. confirm is asked with the person and the machine name read
// from that signed entry, never from the unsigned BUNDLE; only on its nil
// the entry is redeemed: a CSR for key, which the issuer certifies by the
// entry (orgpki.Issuer.EnrolByLog). Run again (a lost answer), the issuer
// certifies the same key again. Every refusal ends "not joined. For a
// fresh QR: nfltr up" and leaves
// dir untouched.
func JoinByPair(ctx context.Context, mb Mailbox, dir string, pins Pins, orgID string, key ed25519.PrivateKey, sid [16]byte, pos uint64, confirm func(person, machine string) error, wait time.Duration, now func() time.Time) (Joined, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	ver, root, rm, cm, err := trust(ctx, mb, orgID, pins, time.Time{}, wait, now)
	if err != nil {
		return Joined{}, fmt.Errorf("%w: %s", err, pairNext)
	}
	entry, p, err := pairEntry(ctx, mb, orgID, root.PublicKey, key.Public(), base64.RawURLEncoding.EncodeToString(sid[:]), pos, wait)
	if err != nil {
		return Joined{}, fmt.Errorf("%w: %s", err, pairNext)
	}
	if err := confirm(p.Act.Person, p.Machine); err != nil {
		return Joined{}, fmt.Errorf("%w: %s", err, pairNext)
	}
	csr, err := csrOf(key)
	if err != nil {
		return Joined{}, err
	}
	a, err := exchange(ctx, mb, orgID, orgpki.Request{ID: randomID(), ReadsLog: true, Enrol: &orgpki.EnrolRequest{CSR: csr, Entry: entry, MachineID: pins.MachineID}}, min(AnswerWait, wait))
	if a.Refused != "" {
		return Joined{}, fmt.Errorf("%w: %s: %s", orgpki.ErrRefused, a.Refused, pairNext)
	}
	if err != nil {
		return Joined{}, fmt.Errorf("%w: %s", err, pairNext)
	}
	if err := fillLog(ctx, mb, orgID, root.PublicKey, &a); err != nil {
		return Joined{}, fmt.Errorf("%w: %s", err, pairNext)
	}
	return installJoin(dir, ver, rm, cm, a, key, p.Machine, now())
}

// pairEntry is the line at pos of the member log the issuer published
// (pinned to root) and its pair body, when it is an OpPair of key and sid
// the log admits; it reads again while the log does not reach pos.
func pairEntry(ctx context.Context, mb Mailbox, orgID string, root, key crypto.PublicKey, sid string, pos uint64, wait time.Duration) ([]byte, orglog.Pair, error) {
	mk, err := orglog.EncodeKey(key)
	if err != nil {
		return nil, orglog.Pair{}, err
	}
	id, err := orglog.KeyID(key)
	if err != nil {
		return nil, orglog.Pair{}, err
	}
	for {
		l, err := ReadLog(ctx, mb, orgID, root, min(pollWait, wait))
		if err != nil {
			return nil, orglog.Pair{}, err
		}
		if l != nil {
			if _, head := l.Head(); head >= pos {
				for _, line := range l.Chain() {
					e, err := orglog.Parse(line)
					if err != nil || e.N != pos {
						continue
					}
					var p orglog.Pair
					if e.Op != orglog.OpPair || json.Unmarshal(e.Body, &p) != nil || p.Act.Key != mk || p.Act.Sid != sid {
						return nil, orglog.Pair{}, fmt.Errorf("the member log's entry %d is not this computer's pair act", pos)
					}
					if _, ok := l.State().Admits(id); !ok {
						return nil, orglog.Pair{}, errors.New("the member log no longer admits this computer's key (the phone that paired it was removed, or the person)")
					}
					return line, p, nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return nil, orglog.Pair{}, fmt.Errorf("the issuer published no member log entry %d before the wait ended", pos)
		case <-time.After(pairPoll):
		}
	}
}

// followLog takes every chain the issuer publishes into m (catch-up: a
// removal or a move the machine's sessions must see; orgmachine
// TakeSequenced keeps only what the machine's pinned log takes). A
// competing entry the machine holds and refuses is logged (orglog.ErrFork:
// what it is, and what the organisation's owner does).
func followLog(ctx context.Context, mb Mailbox, m *orgmachine.Machine, every time.Duration, logger *slog.Logger) {
	followAll(ctx, mb, orgpki.MemberLogMailbox(m.OrgID()), every, func(envs []mailboxmsg.Envelope) error {
		var msgs []orgpki.LogMessage // the segments that changed
		var cp []byte
		for _, e := range envs {
			var msg orgpki.LogMessage
			if err := json.Unmarshal(e.Payload, &msg); err != nil {
				return err
			}
			msgs = append(msgs, msg)
			if msg.Checkpoint != nil {
				cp = msg.Checkpoint
			}
		}
		// The machine's chain grows in the order it is handed entries, and
		// a full segment published again comes after a newer one.
		slices.SortStableFunc(msgs, func(a, b orgpki.LogMessage) int { return cmp.Compare(a.From, b.From) })
		var lines [][]byte
		for _, msg := range msgs {
			lines = append(lines, msg.Lines...)
		}
		_, err := m.TakeSequenced(lines, cp)
		return err
	}, m.Changed, logger)
}

// joinEntry is the device's join entry of key as name, signed by the
// invite's one-shot key on l's head. kept are names the issuer refused, which
// it keeps for other machines.
func joinEntry(l *orglog.Log, invite string, key ed25519.PrivateKey, name string, kept map[string]bool, now time.Time) ([]byte, error) {
	if name == "" {
		return nil, errors.New("a join under a member log names the machine (Pins.Name)")
	}
	ik, err := orgpki.InviteKey(invite)
	if err != nil {
		return nil, err
	}
	mk, err := orglog.EncodeKey(key.Public())
	if err != nil {
		return nil, err
	}
	name = freeName(l, name, kept)
	prev, n := l.Head()
	return orgpki.SignLogEntry(ik, orgpki.LogID(l), prev, n, orglog.OpJoin, orglog.Join{Key: mk, Machine: name}, now)
}

// FreeName is the name a machine that wants name takes in l: name itself,
// or name-2, name-3, ... when l gave a machine that name before (live or
// removed: the issuer certifies a revoked machine's name never again), or a
// machine code or an approver's place names it. One ending in "-" takes the first <name><n>, n
// from 1. It is at most 63 characters long: a longer one is cut before
// the number.
func FreeName(l *orglog.Log, name string) string { return freeName(l, name, nil) }

// freeName is FreeName, and none of kept.
func freeName(l *orglog.Log, name string, kept map[string]bool) string {
	taken := map[string]bool{}
	maps.Copy(taken, kept)
	for _, line := range l.Chain() {
		var named struct {
			Machine string   `json:"machine"`
			Names   []string `json:"names"`
			Place   string   `json:"place"`
		}
		if e, err := orglog.Parse(line); err == nil && json.Unmarshal(e.Body, &named) == nil {
			taken[named.Machine] = true
			taken[strings.TrimPrefix(named.Place, "machine:")] = true
			for _, n := range named.Names {
				taken[n] = true
			}
		}
	}
	return NumberedName(name, func(n string) bool { return taken[n] })
}

// NumberedName is FreeName for the names taken reports.
func NumberedName(name string, taken func(string) bool) string {
	first := 1
	if !strings.HasSuffix(name, "-") {
		if !taken(name) {
			return name
		}
		name, first = name+"-", 2
	}
	for n := first; ; n++ {
		num := strconv.Itoa(n)
		if free := strings.TrimRight(name[:min(len(name)-1, maxName-1-len(num))], "-") + "-" + num; !taken(free) {
			return free
		}
	}
}

// maxName is a relay machine name's longest (relaycore identity
// ValidMachineName): a machine has one name at both.
const maxName = 63
