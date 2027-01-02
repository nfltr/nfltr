// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// A machine the issuer renews no more (its person's sign-in ended, it was off
// past the grace, or the issuer revoked it) signs nothing more into the member
// log, whose entry still names its key: else its person, who may not sign in
// any more, makes a code and is in again on a new machine that needs no
// sign-in. A code it made before brings no machine in either. It may still
// leave, and all of it works again once the person signed in again.
// CodeScope.tla EndSignIn, NoWideCode, NoUseAfterStop (mutants
// ended-maker-signs, ended-makers-code).
func TestAMachineRenewedNoMoreSignsNothingIntoTheLog(t *testing.T) {
	t.Parallel()
	const ana = "ana@example.com"
	type laptop struct {
		s *signInOrg
		o *logOrg
		d device
	}
	joined := func(t *testing.T) laptop {
		s := newSignInOrg(t, "alice@example.com")
		o := logOrgOf(t, s.org)
		inv := logInviteAs(t, s, o, ana, RoleAdmin)
		d := newDevice(t)
		req := s.request(t, d, s.token(t, d, func(c map[string]any) { c["email"], c["sub"] = ana, "sub-"+ana }))
		if err := req.ProveInvite(inv); err != nil {
			t.Fatal(err)
		}
		ik, err := InviteKey(inv)
		if err != nil {
			t.Fatal(err)
		}
		req.Entry = o.sign(t, ik, orglog.OpJoin, orglog.Join{Key: encKey(t, d.ko.Public()), Machine: "ana-laptop"})
		if _, _, err := s.iss.EnrolSignIn(context.Background(), req, t0); err != nil {
			t.Fatal(err)
		}
		return laptop{s, o, d}
	}
	// code is a code ana's laptop signs at at for a machine of hers.
	code := func(t *testing.T, l laptop, at time.Time) (ed25519.PrivateKey, error) {
		ck := newKey(t)
		_, err := l.s.iss.AppendLog(signOn(t, l.s.iss, l.o.id, l.d.ko, orglog.OpCode, orglog.Code{Key: encKey(t, ck.Public()), Person: ana,
			Names: []string{"*"}, Groups: []string{}, May: []string{}, Expires: at.Add(24 * time.Hour).Format(time.RFC3339)}, at), at)
		return ck, err
	}
	leave := func(t *testing.T, l laptop, at time.Time) error {
		_, err := l.s.iss.AppendLog(signOn(t, l.s.iss, l.o.id, l.d.ko, orglog.OpMachineRemove, orglog.MachineRemove{Key: keyID(t, l.d.ko.Public())}, at), at)
		return err
	}
	nothing := func(*testing.T, laptop) {}
	for name, c := range map[string]struct {
		last time.Time // it still renews
		end  func(t *testing.T, l laptop)
		at   time.Time
		back bool // a sign-in brings it back
	}{
		"sign-in ended": {t0.Add(AuthLife), nothing, t0.Add(AuthLife + time.Hour), true},
		"off past the grace": {t0, func(_ *testing.T, l laptop) { l.s.iss.names["ana-laptop"].authUntil = time.Time{} }, // joined by a code: no sign-in ends it
			t0.Add(MachineLife + RenewGrace), false},
		"revoked by the issuer": {t0, func(t *testing.T, l laptop) {
			if err := l.s.iss.Revoke("ana-laptop", t0); err != nil {
				t.Fatal(err)
			}
		}, t0.Add(time.Hour), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := joined(t)
			for at := t0; at.Before(c.at); at = at.Add(20 * 24 * time.Hour) { // the issuer's own certificate lasts
				if err := l.s.iss.RenewIssuer(l.s.root, l.s.groups, at); err != nil {
					t.Fatal(err)
				}
			}
			before, err := code(t, l, c.last)
			if err != nil {
				t.Fatalf("a code while her machine renews: %v", err)
			}
			c.end(t, l)
			at := c.at
			if _, err := code(t, l, at); !errors.Is(err, ErrRefused) {
				t.Errorf("a code after it: %v, want refused", err)
			}
			if cert, _, err := l.o.join(t, l.s.iss, before, newKey(t), "ana-box", at); !errors.Is(err, ErrRefused) || cert != nil {
				t.Errorf("a machine joins by the code made before: %v, want refused", err)
			}
			if c.back {
				l.s.now = at
				req := l.s.request(t, l.d, l.s.token(t, l.d, func(c map[string]any) { c["email"], c["sub"] = ana, "sub-"+ana }))
				if _, _, err := l.s.iss.EnrolSignIn(context.Background(), req, at); err != nil {
					t.Fatalf("she signs in again: %v", err)
				}
				if _, err := code(t, l, at); err != nil {
					t.Errorf("a code after she signed in again: %v", err)
				}
				if _, _, err := l.o.join(t, l.s.iss, before, newKey(t), "ana-box", at); err != nil {
					t.Errorf("a machine joins by the code made before, once she signed in again: %v", err)
				}
			}
			if err := leave(t, l, at); err != nil {
				t.Errorf("her machine leaves: %v", err)
			}
		})
	}
}
