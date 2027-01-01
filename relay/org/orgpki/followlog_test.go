// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// The issuer's records follow the member log (spec/onegroup/GroupIssuer.tla
// Follow): a move or a removal that a stop left between the log's line and
// the issuer's own is finished by the next round or the next entry, and
// where the two differ for another reason nothing decides but an entry that
// names the machine. Mutants in testdata/mutants.txt.

import (
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// stopAfterTheLog appends op's entry and stops the issuer before its own
// line of it; the issuer then starts again from what is on its disk.
func (o *logOrg) stopAfterTheLog(t *testing.T, op string, body any) (line []byte) {
	t.Helper()
	line = o.sign(t, o.root, op, body)
	o.iss.sink = func([]byte) error { return errors.New("stopped") }
	if _, err := o.iss.AppendLog(line, t0); err == nil {
		t.Fatal("the entry was answered as done with no line of the issuer's own")
	}
	o.restart(t)
	return line
}

func (o *logOrg) restart(t *testing.T) {
	t.Helper()
	iss, err := Open(o.lines, o.iss.key, o.sink)
	if err != nil {
		t.Fatal(err)
	}
	if err := iss.TakeMemberLog(slices.Clone(o.kept), func(l []byte) error { o.kept = append(o.kept, l); return nil }); err != nil {
		t.Fatal(err)
	}
	o.iss = iss
}

func (o *logOrg) crlLists(t *testing.T, c *x509.Certificate) bool {
	t.Helper()
	crl, err := o.iss.CRL(t0)
	if err != nil {
		t.Fatal(err)
	}
	return listedIn(t, crl, c)
}

// TestAStoppedMoveIsFinished: the issuer stopped between the machine-move
// and its own line. Until that is finished no certificate is issued in either
// groups; the next round, the next entry or the same entry sent again
// finishes it, the old certificate is listed, and the renewal is in db.
func TestAStoppedMoveIsFinished(t *testing.T) {
	t.Parallel()
	for what, finish := range map[string]func(*testing.T, *logOrg, []byte) error{
		"the next round": func(_ *testing.T, o *logOrg, _ []byte) error { return o.iss.FollowLog(t0) },
		"the next entry": func(t *testing.T, o *logOrg, _ []byte) error {
			_, err := o.iss.AppendLog(o.sign(t, o.root, orglog.OpPersonAdd, orglog.PersonAdd{Email: "ana@example.com"}), t0)
			return err
		},
		"the same entry again": func(_ *testing.T, o *logOrg, line []byte) error {
			a, err := o.iss.AppendLog(line, t0)
			if err == nil && !a.Appended {
				err = errors.New("not answered as appended")
			}
			return err
		},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			o := newLogOrg(t)
			c, k, err := o.redeem(t, o.code(t, o.owner, "web"), "web-1")
			if err != nil {
				t.Fatal(err)
			}
			line := o.stopAfterTheLog(t, orglog.OpMachineMove, orglog.MachineMove{Key: keyID(t, k.Public()), Groups: []string{"db"}})
			renew := func() ([]byte, error) { return o.iss.Renew(NewRenewRequest(c.Raw, k, csr(t, k, "web-1")), t0) }
			if _, err := renew(); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "groups web in the issuer's records and db in the member log") {
				t.Fatalf("a renewal between the two lines: %v, want refused", err)
			}
			if err := finish(t, o, line); err != nil {
				t.Fatal(err)
			}
			if !o.crlLists(t, c) {
				t.Error("the CRL does not list the certificate from before the move")
			}
			der, err := renew()
			if err != nil {
				t.Fatal(err)
			}
			if gs := parse(t, der).Subject.OrganizationalUnit; !slices.Equal(gs, []string{"db"}) {
				t.Errorf("renewed into %v, want [db]", gs)
			}
			n := len(o.lines)
			if err := o.iss.FollowLog(t0); err != nil || len(o.lines) != n {
				t.Errorf("a further round wrote %d lines (%v), want none", len(o.lines)-n, err)
			}
			if gaps := o.iss.LogGaps(); len(gaps) != 0 {
				t.Errorf("gaps after the move: %+v", gaps)
			}
		})
	}
}

// TestAStoppedRemovalIsFinished: the same stop at a machine's or a person's
// removal: the next round lists the certificate.
func TestAStoppedRemovalIsFinished(t *testing.T) {
	t.Parallel()
	for what, remove := range map[string]func(key string) (string, any){
		"machine": func(key string) (string, any) { return orglog.OpMachineRemove, orglog.MachineRemove{Key: key} },
		"person": func(string) (string, any) {
			return orglog.OpPersonRemove, orglog.PersonRemove{Email: "ana@example.com"}
		},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			o := newLogOrg(t)
			o.must(t, o.root, orglog.OpPersonAdd, orglog.PersonAdd{Email: "ana@example.com"})
			c, k, err := o.redeem(t, o.code(t, "ana@example.com", "web"), "ana-1")
			if err != nil {
				t.Fatal(err)
			}
			op, body := remove(keyID(t, k.Public()))
			o.stopAfterTheLog(t, op, body)
			if o.crlLists(t, c) {
				t.Fatal("listed before the round: the stop is not what this tests")
			}
			if err := o.iss.FollowLog(t0); err != nil {
				t.Fatal(err)
			}
			if !o.crlLists(t, c) {
				t.Error("the CRL does not list the removed machine's certificate")
			}
		})
	}
}

// apart is an organisation whose web-1 a move order put into db while the
// member log says web, as an issuer before v2.1.152 left it.
func apart(t *testing.T) (*logOrg, *movedMachine) {
	t.Helper()
	o := newLogOrg(t)
	c, k, err := o.redeem(t, o.code(t, o.owner, "db"), "web-1")
	if err != nil {
		t.Fatal(err)
	}
	o.must(t, o.root, orglog.OpMachineMove, orglog.MachineMove{Key: keyID(t, k.Public()), Groups: []string{"web"}}) // the order came after an entry
	if err := o.iss.commit(Entry{Time: t0, Act: ActRegrouped, Name: "web-1", Groups: []string{"db"}, Serial: serialOf(c)}); err != nil {
		t.Fatal(err)
	}
	// its renewal then took the log's groups, beside a roster saying db
	o.iss.names["web-1"].groups = []string{"web"}
	der, err := o.iss.Renew(NewRenewRequest(c.Raw, k, csr(t, k, "web-1")), t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	o.restart(t)
	return o, &movedMachine{cert: parse(t, der), renew: func() (*x509.Certificate, error) {
		der, err := o.iss.Renew(NewRenewRequest(c.Raw, k, csr(t, k, "web-1")), t0.Add(2*time.Minute))
		if err != nil {
			return nil, err
		}
		return parse(t, der), nil
	}, key: keyID(t, k.Public())}
}

type movedMachine struct {
	cert  *x509.Certificate // its newest, in web
	key   string
	renew func() (*x509.Certificate, error)
}

// TestADifferenceIsTheOwnersToEnd: records and log apart since an order. No
// round, no restart and no entry about something else picks a side, and no
// certificate is issued; a machine-move into either groups ends it, and the
// certificate in the other groups is refused.
func TestADifferenceIsTheOwnersToEnd(t *testing.T) {
	t.Parallel()
	for _, right := range []string{"web", "db"} {
		t.Run(right, func(t *testing.T) {
			t.Parallel()
			o, m := apart(t)
			want := []LogGap{{Machine: "web-1", Groups: []string{"db"}, Logged: []string{"web"}}}
			same := func(when string) {
				t.Helper()
				if got := o.iss.LogGaps(); len(got) != 1 || got[0].Machine != want[0].Machine || !slices.Equal(got[0].Groups, want[0].Groups) || !slices.Equal(got[0].Logged, want[0].Logged) {
					t.Fatalf("%s: gaps %+v, want %+v", when, got, want)
				}
				if _, err := m.renew(); !errors.Is(err, ErrRefused) {
					t.Fatalf("%s: a renewal: %v, want refused", when, err)
				}
			}
			same("at first")
			if err := o.iss.FollowLog(t0); err != nil {
				t.Fatal(err)
			}
			same("after a round")
			o.must(t, o.root, orglog.OpPersonAdd, orglog.PersonAdd{Email: "ana@example.com"})
			same("after another entry")

			o.must(t, o.root, orglog.OpMachineMove, orglog.MachineMove{Key: m.key, Groups: []string{right}})
			if gaps := o.iss.LogGaps(); len(gaps) != 0 {
				t.Fatalf("gaps after the move: %+v", gaps)
			}
			c, err := m.renew()
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(c.Subject.OrganizationalUnit, []string{right}) {
				t.Errorf("renewed into %v, want [%s]", c.Subject.OrganizationalUnit, right)
			}
			if !o.crlLists(t, m.cert) {
				t.Error("the CRL does not list the certificate from before")
			}
		})
	}
}

// TestAMoveOrderIsRefusedUnderTheLog (BIND:group.log): with a member log the
// root's move order moves nothing: a renewal takes the log's groups, so the
// status would show a move that never came. The refusal names what to do.
func TestAMoveOrderIsRefusedUnderTheLog(t *testing.T) {
	t.Parallel()
	o := newLogOrg(t)
	c, _, err := o.redeem(t, o.code(t, o.owner, "web"), "web-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.iss.ApplyOrder(o.moveOrder(t, "web-1", c, []string{"db"}, t0), t0); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "nfltr update") {
		t.Fatalf("a move order: %v, want refused with the next step", err)
	}
	if err := o.admitted(t, c, t0.Add(time.Minute)); err != nil {
		t.Errorf("web-1 after the refused order: %v", err)
	}
	if _, err := o.ver.Check(c, o.iss.Cert(), orgid.Peer{Group: "web"}, t0.Add(time.Minute)); err != nil {
		t.Errorf("web-1 in web after the refused order: %v", err)
	}
}
