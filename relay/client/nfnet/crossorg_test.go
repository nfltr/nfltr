// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
)

// A dial that names a customer's organisation (Target.Org) carries its id
// in the open (pb.TCPData.Org), so the relay resolves the name in the
// customer's account; every other dial carries none and stays in its own
// account, the machine and service a grant held names too (the relay
// model Reach.tla CrossDialNamesOrg, mutant xorg-bare-name).
func TestCrossDialCarriesTheOrganisationTheCallerNamed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newDataRelay(t, true)
		cust, vend := r.org.o, newTestOrg(t)
		eng := vend.machine(t, "eng", "db")
		leaf := must(eng.Certificate()).Leaf
		now := time.Now()
		grant := cust.mint(&x509.Certificate{SerialNumber: cust.serial(), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			URIs:        []*url.URL{orgid.GrantURI(cust.orgID, orgid.Grant{Request: "r-1", Who: "person:eng@vendor.example", Where: "machine:web", Service: "pg", By: "ana@example.com", VOrg: "v"})}},
			cust.iss, leaf.PublicKey, cust.issKey)
		ver := must(orgid.NewVerifier(cust.root, cust.rec, orgid.Fingerprint(cust.root), orgid.Fingerprint(cust.rec)))
		ver.Foreign()
		ok(eng.TakeCrossOrg(cust.orgID, ver, cust.iss, []*x509.Certificate{grant}))
		cfg := r.config(true)
		cfg.Org = eng
		d := dialer(t, cfg)
		for _, c := range []struct {
			t    Target
			want string
		}{
			{Target{Kind: NameTarget, Where: "web", Service: "pg", Org: cust.orgID}, cust.orgID},
			{Target{Kind: NameTarget, Where: "web", Service: "pg"}, ""},                   // the grant's machine and service, no organisation named
			{Target{Kind: NameTarget, Where: "web", Service: "echo"}, ""},                 // another service
			{Target{Kind: NameTarget, Where: "eve", Service: "pg"}, ""},                   // another machine
			{Target{Kind: GroupTarget, Group: "web", Service: "pg"}, ""},                  // a group: a grant names one machine
			{Target{Kind: MachineTarget, Machine: "web", Agent: "pg", Service: "pg"}, ""}, // an agent this machine listed: its own account's
		} {
			for len(r.opens) > 0 { // an earlier dial's later opens
				<-r.opens
			}
			if conn, err := dial(t, d, c.t, DialOptions{}); err == nil {
				_ = conn.Close()
			}
			bound, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			select {
			case open := <-r.opens:
				if open.GetOrg() != c.want {
					t.Errorf("open of %s carries organisation %q, want %q", c.t, open.GetOrg(), c.want)
				}
				// A session into another account is relayed only (the relay
				// gives another account neither the direct paths' control
				// session nor a re-attach, so its cut stream is its end at
				// once); every other session keeps the mode asked.
				if got := sessionDirect(c.t, DirectOn); (got == DirectOff) != (c.want != "") {
					t.Errorf("session to %s: direct mode %v, organisation %q", c.t, got, c.want)
				}
			case <-bound.Done():
				t.Fatalf("no open of %s reached the relay", c.t)
			}
		}
		// An organisation is named with a machine's name alone.
		if _, err := dial(t, d, Target{Kind: GroupTarget, Group: "web", Service: "pg", Org: cust.orgID}, DialOptions{}); CodeOf(err) != CodeUsage {
			t.Errorf("a group of another organisation: %v, want a usage error", err)
		}
		if _, err := dial(t, d, Target{Kind: NameTarget, Where: "web", Service: "pg", Org: cust.orgID}, DialOptions{Plain: true}); CodeOf(err) != CodeUsage {
			t.Errorf("a plain dial into another organisation: %v, want a usage error", err)
		}
	})
}

// A grant that ends between the caller's lookup and the handshake is "not
// found", as one that ended before it: the caller says when it ended, not
// that the far side's certificate is wrong.
func TestAGrantEndedAtTheHandshakeIsNotFound(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newDataRelay(t, true)
		cust := r.org.o
		eng := newTestOrg(t).machine(t, "eng", "db")
		ver := must(orgid.NewVerifier(cust.root, cust.rec, orgid.Fingerprint(cust.root), orgid.Fingerprint(cust.rec)))
		ver.Foreign()
		now := time.Now()
		crl := must(x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Second), NextUpdate: now.Add(time.Hour)}, cust.iss, cust.issKey))
		ok(ver.TakeCRL(crl, cust.iss, now))
		ok(eng.TakeCrossOrg(cust.orgID, ver, cust.iss, nil)) // its grant is no longer one it presents
		cfg := r.config(true)
		cfg.Org = eng
		_, err := dial(t, dialer(t, cfg), Target{Kind: NameTarget, Where: "web", Service: "echo", Org: cust.orgID}, DialOptions{})
		if CodeOf(err) != CodeNotFound || !errors.Is(err, orgid.ErrNoGrant) {
			t.Fatalf("%v, want not_found: no grant", err)
		}
	})
}
