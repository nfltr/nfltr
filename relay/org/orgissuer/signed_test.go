// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgissuer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// rootHere is a root's machine: its store, holding a log whose issuer may
// issue web, and the keys that sign.
type rootHere struct {
	t        *testing.T
	s        *Store
	root     *x509.Certificate
	rk       *ecdsa.PrivateKey
	recovery ed25519.PrivateKey
	issuer   ed25519.PrivateKey
}

func newRootHere(t *testing.T) *rootHere {
	t.Helper()
	h := &rootHere{t: t}
	var err error
	h.rk, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	_, h.recovery, _ = ed25519.GenerateKey(rand.Reader)
	_, h.issuer, _ = ed25519.GenerateKey(rand.Reader)
	id, err := orgpki.OrgID(h.rk.Public())
	check(t, err)
	h.root, err = orgpki.NewRoot(h.rk, id, t0)
	check(t, err)
	rec, err := orgpki.NewRecovery(h.recovery, id, t0)
	check(t, err)
	lines, err := orgpki.Genesis(h.root, rec, "org", orgpki.RootFile, h.cert(h.issuer, 0, "web"), t0)
	check(t, err)
	h.s, err = Lock(t.TempDir())
	check(t, err)
	t.Cleanup(h.s.Unlock)
	check(t, os.WriteFile(h.s.Path(LogFile), append(bytes.Join(lines, []byte("\n")), '\n'), 0o600))
	check(t, WriteKey(h.s.Path(IssuerKeyFile), PEMIssuer, h.issuer, true))
	return h
}

// cert is the root's certificate of key for groups, day days on.
func (h *rootHere) cert(key ed25519.PrivateKey, day int, groups ...string) *x509.Certificate {
	h.t.Helper()
	c, err := orgpki.CertifyIssuer(h.root, h.rk, key.Public().(ed25519.PublicKey), groups, t0.Add(time.Duration(day)*24*time.Hour))
	check(h.t, err)
	return c
}

func (h *rootHere) pins() orgpki.Pins {
	h.t.Helper()
	lines, err := h.s.Lines()
	check(h.t, err)
	p, err := orgpki.ReadPins(lines)
	check(h.t, err)
	return p
}

func entry(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// changed is c with one group's name replaced by another as long: what it
// says changed, its signature did not. The name is long enough never to be
// in the certificate's random bytes, which come first.
func changed(t *testing.T, c *x509.Certificate, from, to string) []byte {
	t.Helper()
	der := bytes.Replace(slices.Clone(c.Raw), []byte(from), []byte(to), 1)
	if p, err := x509.ParseCertificate(der); err != nil || !slices.Contains(p.Subject.OrganizationalUnit, to) {
		t.Fatalf("the changed certificate does not name %s: %v", to, err)
	}
	return der
}

// What a renewal is compared with (spec/orgmove/OrgRenew.tla Newest,
// Unsure): the newest certificate this root signed for this issuer, by the
// root's own signature. An entry that was changed or cut, or that another
// root signed, never counts; after the last that does, it makes the answer
// unsure, so nothing is signed on an older, wider certificate either.
func TestLastSignedCountsOnlyWhatThisRootSigned(t *testing.T) {
	t.Parallel()
	other := newRootHere(t) // another organisation
	for _, tc := range []struct {
		name    string
		file    func(h *rootHere) [][]byte
		want    []string
		damaged bool
	}{
		{"no file: the log's", func(*rootHere) [][]byte { return nil }, []string{"web"}, false},
		{"signed since the log ended", func(h *rootHere) [][]byte {
			return [][]byte{entry(h.cert(h.issuer, 1, "db", "web").Raw)}
		}, []string{"db", "web"}, false},
		{"the newest of several", func(h *rootHere) [][]byte {
			return [][]byte{entry(h.cert(h.issuer, 1, "db", "web").Raw), entry(h.cert(h.issuer, 2, "ops").Raw)}
		}, []string{"ops"}, false},
		{"the log's is newer", func(h *rootHere) [][]byte {
			return [][]byte{entry(h.cert(h.issuer, -1, "db", "web").Raw)}
		}, []string{"web"}, false},
		{"another issuer's", func(h *rootHere) [][]byte {
			return [][]byte{entry(h.cert(other.issuer, 3, "db", "web").Raw)}
		}, []string{"web"}, false},
		{"another root's for this issuer", func(h *rootHere) [][]byte {
			return [][]byte{entry(other.cert(h.issuer, 3, "db", "web").Raw)}
		}, []string{"web"}, true},
		{"changed", func(h *rootHere) [][]byte {
			return [][]byte{entry(changed(h.t, h.cert(h.issuer, 3, "narrower", "web"), "narrower", "database"))}
		}, []string{"web"}, true},
		{"the newest changed, an older one wider", func(h *rootHere) [][]byte {
			return [][]byte{entry(h.cert(h.issuer, 1, "db", "web").Raw), entry(changed(h.t, h.cert(h.issuer, 2, "narrower"), "narrower", "database"))}
		}, []string{"db", "web"}, true},
		{"the newest cut, an older one wider", func(h *rootHere) [][]byte {
			e := entry(h.cert(h.issuer, 2, "web").Raw)
			return [][]byte{entry(h.cert(h.issuer, 1, "db", "web").Raw), e[:len(e)/2]}
		}, []string{"db", "web"}, true},
		{"the first line cut off", func(h *rootHere) [][]byte {
			return [][]byte{entry(h.cert(h.issuer, 1, "db", "web").Raw)[40:]}
		}, []string{"web"}, true},
		{"a cut one, and one signed after it", func(h *rootHere) [][]byte {
			e := entry(h.cert(h.issuer, 1, "db", "web").Raw)
			return [][]byte{e[:len(e)/2], entry(h.cert(h.issuer, 2, "ops").Raw)}
		}, []string{"ops"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newRootHere(t)
			if f := tc.file(h); f != nil {
				check(t, os.WriteFile(h.s.Path(SignedFile), bytes.Join(f, nil), 0o600))
			}
			got, err := h.s.LastSigned(h.pins())
			if tc.damaged != errors.Is(err, ErrSignedDamaged) || !tc.damaged && err != nil {
				t.Fatalf("damaged: %v, want %v", err, tc.damaged)
			}
			if gs := slices.Sorted(slices.Values(got.Subject.OrganizationalUnit)); !slices.Equal(gs, tc.want) {
				t.Fatalf("compared with groups %v, want %v", gs, tc.want)
			}
		})
	}
}

// After a rotation the file still holds what the former root signed, which
// the new root's signature does not check on: no damage, and never counted
// (OrgRenew.tla mutant former-is-damage).
func TestLastSignedAfterARotation(t *testing.T) {
	t.Parallel()
	h := newRootHere(t)
	check(t, h.s.KeepSigned(h.cert(h.issuer, 1, "db", "web").Raw))
	iss, err := h.s.Open()
	check(t, err)
	nk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	at := t0.Add(48 * time.Hour)
	cross, err := orgpki.CrossSign(iss.Recovery(), h.recovery, nk.Public(), iss.Root(), at)
	check(t, err)
	_, ik, _ := ed25519.GenerateKey(rand.Reader)
	check(t, iss.Rotate(cross, "org-2", "", nk, ik, []string{"web"}, at))
	got, err := h.s.LastSigned(h.pins())
	if err != nil || !slices.Equal(got.Subject.OrganizationalUnit, []string{"web"}) {
		t.Fatalf("after a rotation: groups %v, %v; want the new issuer's web, no damage", got.Subject.OrganizationalUnit, err)
	}
}

// A revoke lists every certificate the file holds: one that was cut does
// not take the next with it.
func TestSignedReadsPastACutEntry(t *testing.T) {
	t.Parallel()
	h := newRootHere(t)
	cut := entry(h.cert(h.issuer, 1, "web").Raw)
	check(t, os.WriteFile(h.s.Path(SignedFile), cut[:len(cut)/2], 0o600))
	next := h.cert(h.issuer, 2, "web")
	check(t, h.s.KeepSigned(next.Raw))
	got, err := h.s.Signed()
	check(t, err)
	if len(got) != 1 || !got[0].Equal(next) {
		t.Fatalf("read %d certificates, want the one after the cut entry", len(got))
	}
}
