// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// onIssuer runs f on the harness's issuer, under its directory's lock.
func (h *harness) onIssuer(f func(*orgpki.Issuer)) {
	h.t.Helper()
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		h.t.Fatal(err)
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		h.t.Fatal(err)
	}
	f(iss)
}

// movable is a machine a test moves and then renews with its own key.
type movable struct {
	key  ed25519.PrivateKey
	csr  []byte
	cert *x509.Certificate
}

func (h *harness) movable(name string, groups string) *movable {
	h.t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
	if err != nil {
		h.t.Fatal(err)
	}
	c, err := h.redeemCode(strings.TrimSpace(h.ok("token", "--name", name, "--group", groups)), name, key, csr)
	if err != nil {
		h.t.Fatal(err)
	}
	return &movable{key: key, csr: csr, cert: c}
}

// renew is m's renewal at the issuer, as its keeper asks for it.
func (h *harness) renew(m *movable) (*x509.Certificate, error) {
	h.t.Helper()
	var der []byte
	var err error
	h.onIssuer(func(iss *orgpki.Issuer) {
		der, err = iss.Renew(orgpki.NewRenewRequest(m.cert.Raw, m.key, m.csr), h.clock())
	})
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// admits checks c as a machine that serves does, with the issuer's member
// log, a checkpoint of it and the CRL of now: nil when c is let in where a
// rule names group.
func (h *harness) admits(c *x509.Certificate, group string) (err error) {
	h.t.Helper()
	must := func(err error) {
		h.t.Helper()
		if err != nil {
			h.t.Fatal(err)
		}
	}
	h.onIssuer(func(iss *orgpki.Issuer) {
		now := h.clock()
		v, verr := orgid.NewVerifier(iss.Root(), iss.Recovery(), orgid.Fingerprint(iss.Root()), orgid.Fingerprint(iss.Recovery()))
		must(verr)
		_, verr = v.TakeLog(iss.MemberLog())
		must(verr)
		l, verr := orgpki.PinMemberLog(iss.Root().PublicKey, iss.MemberLog())
		must(verr)
		cp, verr := orglog.SignCheckpoint(h.keys.keys[iss.RootLabel()], orglog.NewCheckpoint(l, nil, orglog.Numbers{}, now))
		must(verr)
		_, verr = v.TakeCheckpoint(cp, now)
		must(verr)
		crl, verr := iss.CRL(now)
		must(verr)
		must(v.TakeCRL(crl, iss.Cert(), now))
		_, err = v.Check(c, iss.Cert(), orgid.Peer{Group: group}, now)
	})
	return err
}

// TestApprovedMoveSurvivesTheRenewal: a move from the dashboard, approved,
// reaches the member log, which a renewal takes the groups from. The
// machine renews into db alone, and a rule for web lets in neither its new
// certificate nor the one from before.
func TestApprovedMoveSurvivesTheRenewal(t *testing.T) {
	t.Parallel()
	h, relay, _, _ := approveOnGroups(t, newHarness(t), "web,db")
	m := h.movable("api-1", "web")
	if err := h.admits(m.cert, "web"); err != nil {
		t.Fatalf("api-1 in web, before the move: %v", err)
	}
	var sm orgpki.StatusMember
	waitFor(t, "the status names api-1", func() (ok bool) { sm, ok = relay.member(t, "api-1"); return ok })
	h.ask(relay, dashAsk{ID: "w-1", Act: "move", Name: "api-1", Serial: sm.Serial, Groups: []string{"db"}})
	h.accessOK("approve", "w-1")

	c, err := h.renew(m)
	if err != nil {
		t.Fatalf("the renewal after the move: %v", err)
	}
	if !slices.Equal(c.Subject.OrganizationalUnit, []string{"db"}) {
		t.Errorf("renewed into groups %v, want [db]", c.Subject.OrganizationalUnit)
	}
	if err := h.admits(c, "db"); err != nil {
		t.Errorf("the new certificate where a rule names db: %v", err)
	}
	for what, c := range map[string]*x509.Certificate{"new": c, "old": m.cert} {
		if err := h.admits(c, "web"); err == nil {
			t.Errorf("the %s certificate is let in where a rule names web", what)
		}
	}
	waitFor(t, "the status shows the renewal, in db", func() bool {
		now, _ := relay.member(t, "api-1")
		return now.Serial != sm.Serial && slices.Equal(now.Groups, []string{"db"})
	})
	if keys, in := h.logged("api-1"); len(keys) != 1 || !slices.Equal(in, []string{"db"}) {
		t.Errorf("the member log has %d keys of api-1, in groups %v", len(keys), in)
	}
}

// logged is the keys the member log admits for machine name, and its groups.
func (h *harness) logged(name string) (keys, groups []string) {
	st := h.memberState(h.t)
	for k, m := range st.Machines {
		if _, ok := st.Admits(k); ok && m.Machine == name {
			keys, groups = append(keys, k), m.Groups
		}
	}
	return keys, groups
}

// TestApprovedRevokeReachesTheLog: a revoke from the dashboard removes the
// machine's key from the member log too, so what it signs there counts no
// more; for one that an older nfltr left in the log it names the command that
// removes it.
func TestApprovedRevokeReachesTheLog(t *testing.T) {
	t.Parallel()
	for _, before := range []string{"live", "revoked by the issuer alone"} {
		t.Run(before, func(t *testing.T) {
			h, relay, _, m := approveOnGroups(t, newHarness(t), "web,db")
			if before != "live" {
				h.onIssuer(func(iss *orgpki.Issuer) {
					if err := iss.Revoke("web-1", h.clock()); err != nil {
						t.Fatal(err)
					}
				})
				waitFor(t, "the status shows web-1 revoked", func() bool { m, _ := relay.member(t, "web-1"); return m.Revoked })
				if _, _, errs := h.run("", "status"); !strings.Contains(errs, "run nfltr machines revoke web-1 on an admin's machine") {
					t.Errorf("status does not name what finishes the revoke: %s", errs)
				}
			}
			h.ask(relay, dashAsk{ID: "w-1", Act: "revoke", Name: "web-1", Serial: m.Serial})
			if before != "live" {
				if code, _, errs := h.access("approve", "w-1"); code != 1 || !strings.Contains(errs, "web-1 is revoked already: nfltr machines revoke web-1 finishes") {
					t.Fatalf("approve of a revoke done half way: %d %s", code, errs)
				}
				return
			}
			if out := h.accessOK("approve", "w-1"); !strings.Contains(out, "web-1 is revoked") {
				t.Fatalf("approve: %q", out)
			}
			if keys, _ := h.logged("web-1"); len(keys) != 0 {
				t.Error("the member log still admits the revoked machine's key")
			}
			waitFor(t, "the status shows web-1 revoked", func() bool { m, _ := relay.member(t, "web-1"); return m.Revoked })
			if ids := relay.wishIDs(); len(ids) != 0 {
				t.Errorf("the wish is still pending: %v", ids)
			}
		})
	}
}

// behindRelay answers the next reads of the member log with old: its copy
// from before the machine the status names already.
type behindRelay struct {
	*approveRelay
	box   string
	old   []mailboxmsg.Envelope
	reads atomic.Int32
}

func (r *behindRelay) Pull(ctx context.Context, box string, after uint64, limit int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	if box == r.box && r.reads.Add(-1) >= 0 {
		return r.old, "", nil
	}
	return r.approveRelay.Pull(ctx, box, after, limit, wait)
}

// TestApprovedRevokeWaitsForTheLog: the relay holds the status that names a
// new machine and the member log from before it. The revoke waits for the log
// and removes the key there; it does not go past it.
func TestApprovedRevokeWaitsForTheLog(t *testing.T) {
	t.Parallel()
	h, relay, org, _ := approveOnGroups(t, newHarness(t), "web,db")
	behind := &behindRelay{approveRelay: relay, box: orgpki.MemberLogMailbox(org)}
	var err error
	if behind.old, _, err = relay.Pull(t.Context(), behind.box, 0, 0, 0); err != nil || len(behind.old) == 0 {
		t.Fatalf("the member log before api-1: %d messages, %v", len(behind.old), err)
	}
	h.movable("api-1", "web")
	var sm orgpki.StatusMember
	waitFor(t, "the status names api-1", func() (ok bool) { sm, ok = relay.member(t, "api-1"); return ok })
	h.ask(relay, dashAsk{ID: "w-1", Act: "revoke", Name: "api-1", Serial: sm.Serial})
	behind.reads.Store(1)
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return behind, nil }
	h.accessOK("approve", "w-1")
	if behind.reads.Load() >= 0 {
		t.Fatal("the log from before was not read: the test shows nothing")
	}
	if keys, _ := h.logged("api-1"); len(keys) != 0 {
		t.Error("the member log still admits the revoked machine's key")
	}
}

// A reading that takes longer than the log may lag, on a slow relay or a
// starved machine, does not end the wait: what it found is looked at again,
// and only a difference that stays is one.
func TestASlowReadingIsNotTheLastWord(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		slow  []time.Duration // the readings that find the log behind
		level bool            // the reading after them finds it level
	}{
		"the first":          {slow: []time.Duration{logBehind + time.Second}, level: true},
		"the second":         {slow: []time.Duration{0, logBehind + time.Second}, level: true},
		"both":               {slow: []time.Duration{logBehind + time.Second, logBehind + time.Second}, level: false},
		"none, and it stays": {level: false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				reads, start, level := 0, time.Now(), false
				err := untilLogged(t.Context(), func() (bool, error) {
					reads++
					if reads <= len(c.slow) {
						time.Sleep(c.slow[reads-1])
						return false, nil
					}
					level = c.level
					return level, nil
				})
				if err != nil || reads <= len(c.slow) {
					t.Fatalf("ended after %d readings, %v: %v", reads, time.Since(start), err)
				}
				if !c.level && time.Since(start) < logBehind {
					t.Errorf("a difference was called one after %v", time.Since(start))
				}
			})
		})
	}
}

// machinesMove is nfltr machines move in h.
func (h *harness) machinesMove(args ...string) (int, string, string) {
	var out, errs bytes.Buffer
	e := h.env
	e.stdin, e.stdout, e.stderr = strings.NewReader(""), &out, &errs
	return runMachinesMove(args, e), out.String(), errs.String()
}

// TestMachinesMove: the direct command writes the same entry under one
// question, says what comes next, and refuses with nothing signed what cannot
// be; run again after it is done it is such a refusal.
func TestMachinesMove(t *testing.T) {
	t.Parallel()
	h, relay, _, _ := approveOnGroups(t, newHarness(t), "web,db")
	h.keys.summaries = nil
	for _, c := range []struct {
		code int
		want string
		args []string
	}{
		{2, "usage: nfltr machines move NAME --group", []string{"web-1"}},
		{2, "usage: nfltr machines move NAME --group", []string{"--group", "db"}},
		{1, "nfltr org status lists them", []string{"web-9", "--group", "db"}},
		{1, "nfltr org issuer renew --groups", []string{"web-1", "--group", "ops"}},
		{1, "web-1 is in groups web already", []string{"web-1", "--group", "web"}},
	} {
		code, out, errs := h.machinesMove(c.args...)
		if code != c.code || !strings.Contains(errs, c.want) || out != "" {
			t.Errorf("machines move %v: exit %d %q %s", c.args, code, out, errs)
		}
		if code == 1 && !strings.Contains(errs, "nothing was signed") {
			t.Errorf("machines move %v does not say that nothing was signed: %s", c.args, errs)
		}
	}
	if len(h.keys.summaries) != 0 {
		t.Fatalf("a refusal asked for the root: %q", h.keys.summaries)
	}
	code, out, errs := h.machinesMove("web-1", "--group", "db,web")
	if code != 0 || !strings.Contains(out, "moved web-1 to groups db,web") || !strings.Contains(out, "Next: nfltr access list") {
		t.Fatalf("machines move: exit %d %q %s", code, out, errs)
	}
	if len(h.keys.summaries) != 1 || !strings.Contains(h.keys.summaries[0], "move web-1") || !strings.Contains(h.keys.summaries[0], "to groups db,web") {
		t.Errorf("the root was asked %q", h.keys.summaries)
	}
	if _, in := h.logged("web-1"); !sameSet(in, []string{"web", "db"}) {
		t.Errorf("the member log has web-1 in %v", in)
	}
	waitFor(t, "the status shows both groups", func() bool { m, _ := relay.member(t, "web-1"); return sameSet(m.Groups, []string{"web", "db"}) })
	if code, _, errs := h.machinesMove("web-1", "--group", "web,db"); code != 1 || !strings.Contains(errs, "already; nothing was signed") {
		t.Errorf("again: exit %d %s", code, errs)
	}
}

// cutRelay refuses requests to the issuer while cut.
type cutRelay struct {
	*approveRelay
	cut atomic.Bool
}

func (r *cutRelay) Append(ctx context.Context, box string, payload []byte, o mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	if r.cut.Load() {
		return mailboxclient.Appended{}, errors.New("the relay is gone")
	}
	return r.approveRelay.Append(ctx, box, payload, o)
}

// TestApproveMoveCutIsFinishedByAnother: the relay goes once the root signed.
// The error says so and what to do, the groups are the old ones on both sides,
// and the same change asked again moves the machine.
func TestApproveMoveCutIsFinishedByAnother(t *testing.T) {
	t.Parallel()
	h, relay, _, m := approveOnGroups(t, newHarness(t), "web,db")
	cut := &cutRelay{approveRelay: relay}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return cut, nil }
	h.ask(relay, dashAsk{ID: "w-1", Act: "move", Name: "web-1", Serial: m.Serial, Groups: []string{"db"}})
	cut.cut.Store(true)
	code, _, errs := h.access("approve", "w-1")
	if code != 1 || strings.Contains(errs, "nothing was signed") || !strings.Contains(errs, "this request is spent") || len(relay.reported()) != 1 {
		t.Fatalf("approve with the relay gone: exit %d %s, reported %q", code, errs, relay.reported())
	}
	if _, in := h.logged("web-1"); !slices.Equal(in, []string{"web"}) {
		t.Fatalf("the member log has web-1 in %v", in)
	}
	cut.cut.Store(false)
	h.ask(relay, dashAsk{ID: "w-2", Act: "move", Name: "web-1", Serial: m.Serial, Groups: []string{"db"}})
	h.accessOK("approve", "w-2")
	if _, in := h.logged("web-1"); !slices.Equal(in, []string{"db"}) {
		t.Fatalf("after the second run the member log has web-1 in %v", in)
	}
}

// TestStatusNamesWhatEndsADifference: an organisation where a move order of
// an older nfltr left the issuer's records in db and the member log in web.
// nfltr org status fails, names both and the command, and that command ends
// it whichever of the two is right.
func TestStatusNamesWhatEndsADifference(t *testing.T) {
	t.Parallel()
	for _, right := range []string{"web", "db"} {
		t.Run(right, func(t *testing.T) {
			h, relay, _, m := approveOnGroups(t, newHarness(t), "web,db")
			h.regroupedByOrder(t, "web-1", m.Serial, "db")
			waitFor(t, "the status shows the issuer's records", func() bool { m, _ := relay.member(t, "web-1"); return slices.Equal(m.Groups, []string{"db"}) })
			const says = "web-1 is in groups db in the issuer's records and in groups web in the member log"
			code, _, errs := h.run("", "status")
			if code != 1 || !strings.Contains(errs, says) || !strings.Contains(errs, "nfltr machines move web-1 --group") {
				t.Fatalf("status: exit %d %s", code, errs)
			}
			if code, _, errs := h.machinesMove("web-1", "--group", right); code != 0 {
				t.Fatalf("machines move web-1 --group %s: exit %d %s", right, code, errs)
			}
			if _, _, errs := h.run("", "status"); strings.Contains(errs, "in the issuer's records") {
				t.Errorf("status after it: %s", errs)
			}
			if _, in := h.logged("web-1"); !slices.Equal(in, []string{right}) {
				t.Errorf("the member log has web-1 in %v, want [%s]", in, right)
			}
		})
	}
}

// regroupedByOrder adds the line to the issuer's own log that a move order
// wrote, with none in the member log.
func (h *harness) regroupedByOrder(t *testing.T, name, serial string, groups ...string) {
	t.Helper()
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Unlock()
	lines, err := s.Lines()
	if err != nil {
		t.Fatal(err)
	}
	prev := sha256.Sum256(lines[len(lines)-1])
	line, err := json.Marshal(orgpki.Entry{Time: h.clock(), Act: orgpki.ActRegrouped, Name: name, Groups: groups, Serial: serial, Prev: hex.EncodeToString(prev[:])})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Sink(line); err != nil {
		t.Fatal(err)
	}
}
