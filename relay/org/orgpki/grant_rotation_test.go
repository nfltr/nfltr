// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// The status lists a grant after a rotation only while the machines, which
// follow it, admit on it: one the former issuer signed ended with its root,
// and so did one an approver's machine signed for the requester's own key, as
// that machine's certificate did; one a passkey signed so goes on.
func TestStatusAfterARotationListsWhatMachinesAdmit(t *testing.T) {
	t.Parallel()
	for name, kind := range map[string]struct{ direct, passkey bool }{
		"the issuer's": {}, "the issuer's, by a passkey": {passkey: true},
		"an approver's machine's own": {direct: true}, "a passkey's own": {direct: true, passkey: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := newGrantOrg(t)
			at := t0.Add(time.Minute)
			alice := o.enrolPhone(t, "alice@acme.com")
			if _, err := o.ver.TakeLog(o.vlog.log.Lines()); err != nil {
				t.Fatal(err)
			}
			o.vlog.checkpoint(t, o.ver, o.root)
			r := o.ask(t, "req-00000001", 4*time.Hour, at)
			a := GrantAct{Act: GrantApprove, ID: r.ID, Digest: r.Digest, Until: at.Add(4 * time.Hour), Who: r.Who, Where: r.Where, Service: r.Service}
			if kind.direct {
				key, err := orglog.KeyID(o.bob.cert.PublicKey)
				if err != nil {
					t.Fatal(err)
				}
				a.Key, a.NB = key, at
			}
			var ans GrantAnswer
			var err error
			if kind.passkey {
				ans, err = o.iss.ApplyGrant(alice.sign(t, o, a, at), at)
			} else {
				ans, err = o.act(t, &o.alice, a, at)
			}
			if err != nil {
				t.Fatal(err)
			}
			g := o.grantCert(t, ans.Serial, at)
			o.takeCRL(t, at)
			if _, err := o.admit(t, o.bob, g, "web", at.Add(time.Second)); err != nil {
				t.Fatalf("before the rotation: %v", err)
			}

			at = at.Add(time.Hour)
			cross, nk := rotate(t, o.org, at, o.rec, o.iss.Recovery())
			if err := o.iss.Rotate(cross, "org-2", "", nk, newKey(t), o.groups, at); err != nil {
				t.Fatal(err)
			}
			o.rotated(t, nk, cross)
			if err := o.ver.TakeRotation(cross.Raw); err != nil {
				t.Fatal(err)
			}
			o.takeCRL(t, at)
			o.rootCrt = cross
			k := o.bob.key.(ed25519.PrivateKey)
			der, err := o.iss.Renew(NewRenewRequest(o.bob.cert.Raw, k, csr(t, k, o.bob.cert.Subject.CommonName)), at)
			if err != nil {
				t.Fatal(err)
			}
			o.bob.cert = parse(t, der)
			o.org.admit(t, o.bob.cert)
			_, err = o.admit(t, o.bob, g, "web", at.Add(time.Second))
			if want := kind.direct && kind.passkey; (err == nil) != want {
				t.Errorf("a machine admits on the grant after the rotation: %v, want %v", err, want)
			}
			if n := len(o.status(t, at).Grants); (n == 1) != (err == nil) {
				t.Errorf("the status lists %d grants, and a machine's answer is: %v", n, err)
			}
		})
	}
}
