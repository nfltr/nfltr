// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

// A relay whose server was put back from an older copy
// (spec/RelayRestored.tla): what was removed since the copy stays removed.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// LastSeqs is mailboxclient.Client's: the last number given in each mailbox.
func (r *relay) LastSeqs(_ context.Context, prefix string) (map[string]uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.down {
		return nil, errMailboxDown
	}
	out := map[string]uint64{}
	for box, seq := range r.seq {
		if strings.HasPrefix(box, prefix) {
			out[box] = seq
		}
	}
	return out, nil
}

// copied is a copy of the relay's store as it is now; put back, it is what
// the relay holds: its mailboxes, their numbers and the idempotency keys as
// they were, and nothing of what it held in memory (the copies). Whether a
// parked pull fails meanwhile is the caller's (deaf).
func (r *relay) copied() (restore func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	clone := func(m map[string][]mailboxmsg.Envelope) map[string][]mailboxmsg.Envelope {
		out := map[string][]mailboxmsg.Envelope{}
		for k, v := range m {
			out[k] = slices.Clone(v)
		}
		return out
	}
	boxes, seq, keys, to := clone(r.boxes), maps.Clone(r.seq), maps.Clone(r.keys), maps.Clone(r.to)
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.boxes, r.seq, r.keys, r.to = clone(boxes), maps.Clone(seq), maps.Clone(keys), maps.Clone(to)
		r.copies, r.statuses = nil, nil
	}
}

// lose has every read of the relay fail for d.
func (r *relay) lose(d time.Duration) {
	set := func(down bool) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.down = down
		close(r.wake) // the parked pulls fail too
		r.wake = make(chan struct{})
	}
	set(true)
	sleepCtx(context.Background(), d)
	set(false)
}

// restoredFleet is a fleet in a synctest bubble with the product's own
// intervals, its machine off, its relay with both copies.
func restoredFleet(t *testing.T) *fleet {
	return newFleetWith(t, func(f *fleet) { f.clk.live, f.copy, f.noWatch, f.wait = true, true, true, serveWait })
}

// admits is whether f's machine admits its certificate cur by the list it
// holds.
func (f *fleet) admits(t *testing.T, cur *x509.Certificate) bool {
	t.Helper()
	_, err := f.m.CheckServer([]*x509.Certificate{cur, issuerOf(t, f.dir)}, "web-1", f.clk.Now())
	return err == nil
}

func (f *fleet) revoke(t *testing.T) {
	t.Helper()
	if _, err := orgissuer.RevokeMachines(f.org.dir, []string{"m-web-1"}, f.clk.Now()); err != nil {
		t.Fatal(err)
	}
}

// eachRestore runs f in a bubble for a restore whose switch the issuer saw
// (its read failed) and one it did not (it was asleep, or it was quick).
func eachRestore(t *testing.T, f func(t *testing.T, back func(r *relay, restore func()))) {
	for name, back := range map[string]func(*relay, func()){
		"seen":   func(r *relay, restore func()) { restore(); r.lose(time.Second) },
		"unseen": func(_ *relay, restore func()) { restore() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f(t, func(r *relay, restore func()) {
					synctest.Wait() // between two calls of the issuer's: a server put back was down first
					back(r, restore)
				})
			})
		})
	}
}

// An access revoked while the shared machine was off, and the relay then put
// back from a copy older than the revoke: the machine, back a round of the
// issuer's later, refuses it at once (RelayRestored.tla NewestHeld; mutants
// status-only, loss-only). Before, the issuer believed the relay held its
// newest list, and the machine let the revoked in for minutes.
func TestRevokedBeforeARestoreIsRefusedAfterIt(t *testing.T) {
	t.Parallel()
	eachRestore(t, func(t *testing.T, back func(*relay, func())) {
		f := restoredFleet(t)
		cur, _ := f.m.Current()
		sleepCtx(t.Context(), 2*serveWait)
		restore := f.relay.copied()
		f.revoke(t)
		sleepCtx(t.Context(), 2*serveWait)
		back(f.relay, restore)
		sleepCtx(t.Context(), 2*serveWait)
		if !f.admits(t, cur) {
			t.Fatal("the machine refused before it asked: nothing is shown")
		}
		on := time.Now()
		keep(t, f.ctx, f.keeperOf())
		for f.admits(t, cur) {
			if time.Since(on) > time.Hour {
				t.Fatal("the revoked access works an hour after the restore")
			}
			sleepCtx(t.Context(), time.Second)
		}
		if d := time.Since(on); d > time.Second {
			t.Errorf("the revoked access worked %s after the machine's start, want none", d)
		}
	})
}

// keeperOf is f's keeper with the product's own intervals.
func (f *fleet) keeperOf() Keeper {
	return Keeper{Mailbox: f.mailbox(), Machine: f.m, Logger: quiet(), Now: f.clk.Now}
}

// Everything the issuer publishes is on the restored relay again after one
// round: the member log (with the list unchanged since the copy: mutant
// one-box), the root's record, the status and the CRL's copy.
func TestRestoredRelayHoldsAllThatWasPublished(t *testing.T) {
	t.Parallel()
	eachRestore(t, func(t *testing.T, back func(*relay, func())) {
		f := restoredFleet(t)
		g, err := orgpki.MemberLogGenesis(f.org.rootKey, f.org.id, "test", [2]crypto.PublicKey{f.org.recKey.Public(), f.org.recKey2.Public()}, time.Now()) // holdLog made recKey2
		check(t, err)
		sleepCtx(t.Context(), 2*serveWait)
		restore := f.relay.copied()
		f.org.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
			_, err := iss.AppendLog(g, time.Now())
			check(t, err)
		})
		sleepCtx(t.Context(), 2*serveWait)
		newest := func() map[string][]byte {
			out := map[string][]byte{}
			for _, box := range []string{orgpki.RootMailbox(f.org.id), orgid.CRLMailbox(f.org.id), orgpki.MemberLogMailbox(f.org.id)} {
				out[box], err = latest(f.ctx, f.relay, box, 0)
				check(t, err)
			}
			return out
		}
		want := newest()
		back(f.relay, func() {
			restore()
			if bytes.Equal(newest()[orgpki.MemberLogMailbox(f.org.id)], want[orgpki.MemberLogMailbox(f.org.id)]) {
				t.Fatal("the copy holds the newest log: nothing is shown")
			}
		})
		restoredAt := f.clk.Now()
		sleepCtx(t.Context(), 2*serveWait)
		list := f.signedSince(t, restoredAt) // signed anew: the relay's hosted signer takes none from before the restore
		want[orgid.CRLMailbox(f.org.id)] = list
		for box, got := range newest() {
			if !bytes.Equal(got, want[box]) {
				t.Errorf("%s: the restored relay does not hold what was published", box)
			}
		}
		if f.status(t) == nil {
			t.Error("the restored relay has no status copy")
		}
		if msg, _ := (copyRelay{f.relay}).OrgCRL(f.ctx, f.org.id); !bytes.Equal(msg, list) {
			t.Error("the restored relay has no copy of the newest CRL")
		}
	})
}

// signedSince is the message of the issuer's CRL, which it must have signed
// at or after from.
func (f *fleet) signedSince(t *testing.T, from time.Time) (msg []byte) {
	t.Helper()
	f.org.do(t, func(iss *orgpki.Issuer, st *orgissuer.Store) {
		der, err := st.ReadCRL()
		check(t, err)
		crl, err := x509.ParseRevocationList(der)
		check(t, err)
		if crl.ThisUpdate.Before(from.Truncate(time.Second)) {
			t.Errorf("the issuer's list is of %s, before %s: a restored relay's hosted signer does not take it", crl.ThisUpdate, from)
		}
		msg, err = json.Marshal(orgid.CRLMessage{CRL: der, Issuer: iss.Cert().Raw})
		check(t, err)
	})
	return msg
}

// An issuer that starts signs its list anew, however young the last: started
// after a restore, it frees its organisation at the relay's hosted signer in
// its first round, not an hour later (RelayRestored.tla SignList). While it
// runs it keeps to its hour.
func TestStartedIssuerSignsItsListAnew(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		o, r := newOrg(t, time.Now()), newRelay()
		var last []byte
		for range 2 {
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			start := time.Now()
			go func() {
				defer close(done)
				_ = Service{Mailbox: copyRelay{r}, Dir: o.dir, Logger: quiet(), noWatch: true}.Run(ctx)
			}()
			f := &fleet{org: o}
			sleepCtx(ctx, time.Second)
			first := f.signedSince(t, start)
			if bytes.Equal(first, last) {
				t.Error("started again, the issuer put the list from before")
			}
			sleepCtx(ctx, 10*time.Minute)
			if last = f.signedSince(t, start); !bytes.Equal(first, last) {
				t.Error("the running issuer signed another list within the hour")
			}
			cancel()
			<-done
		}
	})
}

// A relay that only restarted (its mailboxes as they were, its copies in
// memory gone) has the CRL's copy again a round after the issuer saw its
// read fail, not copyEvery later (mutant loss-forgets-nothing).
func TestLostRelayGetsTheListsCopyAgainAtOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := restoredFleet(t)
		sleepCtx(t.Context(), 2*serveWait)
		f.relay.mu.Lock()
		f.relay.copies = nil
		f.relay.mu.Unlock()
		f.relay.lose(time.Second)
		sleepCtx(t.Context(), 2*serveWait)
		if msg, _ := (copyRelay{f.relay}).OrgCRL(f.ctx, f.org.id); msg == nil {
			t.Error("two rounds after the relay's restart it has no copy of the list")
		}
	})
}

// The relay is older by a lower number, and by a mailbox it does not name
// (made after the copy; mutant restored-unnamed), said once until it names
// it again (mutant restored-every-round).
func TestRelayOlder(t *testing.T) {
	t.Parallel()
	r := newRelay()
	s := &service{Service: Service{Mailbox: r}, org: "o", unnamed: map[string]bool{}}
	const box = "org.o.answers"
	for i, c := range []struct {
		holds, gave uint64 // the relay's last number (0: not named), the last it gave
		older       bool
	}{{3, 3, false}, {2, 3, true}, {0, 3, true}, {0, 3, false}, {1, 1, false}, {0, 1, true}} {
		r.seq = map[string]uint64{}
		if c.holds > 0 {
			r.seq[box] = c.holds
		}
		s.seqs = map[string]uint64{box: c.gave}
		if got := s.relayOlder(t.Context()); got != c.older {
			t.Errorf("step %d: the relay's last %d, it gave %d: older %v, want %v", i, c.holds, c.gave, got, c.older)
		}
	}
}

// A request posted to the restored relay is answered: its number there is
// one the issuer read past before (RelayRestored.tla RequestsRead; mutants
// keep-cursor, published-only). Before, a revoke sent after a restore was
// never read until the issuer was started again.
func TestRequestAfterARestoreIsAnswered(t *testing.T) {
	t.Parallel()
	eachRestore(t, func(t *testing.T, back func(*relay, func())) {
		f := restoredFleet(t)
		ask := func(what string, i int) {
			t.Helper()
			// A refused request: it changes nothing the issuer publishes.
			if _, err := SendPolicy(f.ctx, f.relay, f.org.id, orgid.SignedPolicy{Body: fmt.Append(nil, i)}, time.Minute); !errors.Is(err, ErrIssuerRefused) {
				t.Fatalf("%s: %v, want the issuer's refusal", what, err)
			}
		}
		sleepCtx(t.Context(), 2*serveWait)
		restore := f.relay.copied()
		for i := range 3 {
			ask("a request before the restore", i)
		}
		back(f.relay, restore)
		for i := range 3 {
			ask("a request after the restore", 10+i)
		}
	})
}

// A machine that stayed on takes a revoke made after the restore at its
// push: its place in the mailbox was past the restored numbers. The read
// that failed starts it from the front again (mutant stale-place; before,
// the next fresh read, up to FollowEvery later).
func TestRevokeAfterARestoreReachesAMachineThatStayedOn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFleetWith(t, func(f *fleet) { f.clk.live, f.noWatch, f.wait = true, true, serveWait }) // the mailbox alone
		keep(t, f.ctx, f.keeperOf())
		cur, _ := f.m.Current()
		restore := f.relay.copied()
		for range 5 { // the relay's numbers go on, then back
			f.org.do(t, func(iss *orgpki.Issuer, s *orgissuer.Store) {
				der, err := iss.CRL(time.Now())
				check(t, err)
				check(t, s.WriteCRL(der, iss.Cert()))
			})
			sleepCtx(t.Context(), 2*serveWait)
		}
		restore()
		f.relay.lose(time.Second)
		sleepCtx(t.Context(), time.Minute)
		f.revoke(t)
		at := time.Now()
		for f.admits(t, cur) {
			sleepCtx(t.Context(), time.Second)
		}
		if d := time.Since(at); d > 2*serveWait {
			t.Errorf("a revoke after the restore took %s to reach the machine, want a round of the issuer's", d)
		}
	})
}

// Another organisation's access, given back after the copy: the restored
// relay's list names its request again within a round, so no serving
// machine takes a grant of it, and the machine that was off holds that
// list once it asked.
func TestCrossAccessEndedBeforeARestoreStaysEnded(t *testing.T) {
	t.Parallel()
	eachRestore(t, func(t *testing.T, back func(*relay, func())) {
		f := restoredFleet(t)
		v := newVendorOrg(t, time.Now())
		if _, err := SendCrossGrant(f.ctx, f.relay, f.org.id, v.id, v.ask(t, f, "xreq-0001", "pg"), hang); err != nil {
			t.Fatal(err)
		}
		sleepCtx(t.Context(), 2*serveWait)
		listed := func() bool {
			der, err := PublishedRevocationList(f.ctx, f.relay, f.org.root(t), time.Now())
			check(t, err)
			crl, err := x509.ParseRevocationList(der)
			check(t, err)
			return slices.ContainsFunc(crl.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool {
				return e.SerialNumber.Cmp(orgid.DirectSerial(f.org.id, "xreq-0001")) == 0
			})
		}
		restore := f.relay.copied()
		if _, err := SendCrossGrant(f.ctx, f.relay, f.org.id, v.id, v.giveBack(t, f, "xreq-0001"), hang); err != nil {
			t.Fatal(err)
		}
		sleepCtx(t.Context(), 2*serveWait)
		if !listed() {
			t.Fatal("the list does not name the request given back: nothing is shown")
		}
		back(f.relay, func() {
			restore()
			if listed() {
				t.Fatal("the copy names the request given back: nothing is shown")
			}
		})
		sleepCtx(t.Context(), 2*serveWait)
		if !listed() {
			t.Error("the access given back before the restore is back on the restored relay")
		}
	})
}

// A machine that was off asks the relay once before it serves (CatchUp), so
// it admits no one revoked meanwhile. With a relay that does not answer it
// serves on by the list it holds, and is held up no longer than catchUpWait.
func TestCatchUpBeforeServing(t *testing.T) {
	t.Parallel()
	for _, answers := range []bool{true, false} {
		t.Run(fmt.Sprintf("relay-answers=%v", answers), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := restoredFleet(t)
				cur, _ := f.m.Current()
				f.revoke(t)
				sleepCtx(t.Context(), 2*serveWait)
				if !f.admits(t, cur) {
					t.Fatal("the machine refused before it asked: nothing is shown")
				}
				var mb Mailbox = f.mailbox()
				if !answers {
					mb = silent{copyRelay{f.relay}}
				}
				at := time.Now()
				CatchUp(t.Context(), mb, f.m, time.Now, quiet())
				if got := f.admits(t, cur); got == answers {
					t.Errorf("the machine admits the revoked: %v", got)
				}
				if d := time.Since(at); d > catchUpWait {
					t.Errorf("the machine waited %s before it served", d)
				}
			})
		})
	}
}

// The shared machine slept through a revoke (its polls stand, nothing told
// it): the first to ask for access once it is awake is checked by the newest
// list, while its own polls still hang on connections that died. With the
// relay away it waits once, shortly, and admits by the list it holds; one
// whose polls work asks nothing (RelayRestored.tla W_OlderUnseen).
func TestSleptMachineAsksBeforeItAdmits(t *testing.T) {
	t.Parallel()
	for _, answers := range []bool{true, false} {
		t.Run(fmt.Sprintf("relay-answers=%v", answers), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := restoredFleet(t)
				cur, _ := f.m.Current()
				certs := []*x509.Certificate{cur, issuerOf(t, f.dir)}
				knock := func() time.Duration {
					at := time.Now()
					_, _ = f.m.CheckClient(certs, []string{"web"}, at)
					return time.Since(at)
				}
				net := &sleeper{copyRelay: copyRelay{f.relay}}
				k := f.keeperOf()
				k.Mailbox = net
				keep(t, f.ctx, k)
				for range 20 { // awake, its polls answered
					sleepCtx(t.Context(), 17*time.Second)
					before := net.reads.Load()
					if d := knock(); d != 0 || net.reads.Load() != before {
						t.Fatalf("a machine whose polls work waited %s for an ask", d)
					}
				}
				net.asleep.Store(true)
				sleepCtx(t.Context(), 30*time.Second) // the last polls' answers are lost
				f.revoke(t)
				sleepCtx(t.Context(), 5*time.Minute)
				if !f.admits(t, cur) {
					t.Fatal("the machine heard of the revoke in its sleep: nothing is shown")
				}
				net.asleep.Store(!answers)
				if d := knock(); d > 2*time.Second {
					t.Errorf("the first to ask waited %s", d)
				}
				if got := f.admits(t, cur); got == answers {
					t.Errorf("the machine admits the revoked: %v", got)
				}
				if d := knock(); d != 0 {
					t.Errorf("the next to ask waited %s", d)
				}
				sleepCtx(t.Context(), 11*time.Second)
				if d := knock(); d != 0 {
					t.Errorf("an ask was made again after 11 s: waited %s", d)
				}
			})
		})
	}
}

// sleeper is a relay whose reads hang while it is asleep, and those begun
// then hang on (a connection that died) until their caller gives up.
type sleeper struct {
	copyRelay
	asleep atomic.Bool
	reads  atomic.Int64
}

func (s *sleeper) hangs(ctx context.Context) error {
	s.reads.Add(1)
	if s.asleep.Load() {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

func (s *sleeper) Pull(ctx context.Context, box string, after uint64, limit int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	if err := s.hangs(ctx); err != nil {
		return nil, "", err
	}
	envs, next, err := s.copyRelay.Pull(ctx, box, after, limit, wait)
	if s.asleep.Load() { // the answer finds no machine
		<-ctx.Done()
		return nil, "", ctx.Err()
	}
	return envs, next, err
}

func (s *sleeper) OrgCRL(ctx context.Context, org string) ([]byte, error) {
	if err := s.hangs(ctx); err != nil {
		return nil, err
	}
	return s.copyRelay.OrgCRL(ctx, org)
}

func (s *sleeper) OrgStatus(ctx context.Context, org string) ([]byte, error) {
	if err := s.hangs(ctx); err != nil {
		return nil, err
	}
	return s.copyRelay.OrgStatus(ctx, org)
}

// silent is a relay whose every read hangs until its caller gives up.
type silent struct{ copyRelay }

func (silent) Pull(ctx context.Context, _ string, _ uint64, _ int, _ time.Duration) ([]mailboxmsg.Envelope, string, error) {
	<-ctx.Done()
	return nil, "", ctx.Err()
}

func (silent) OrgCRL(ctx context.Context, _ string) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (silent) OrgStatus(ctx context.Context, _ string) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
