// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package signedout

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli/orgclitest"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// tree is every file under dir with its mode and content, the locks and the
// note left out.
func tree(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(p, "lock") || d.Name() == noteFile {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		i, _ := d.Info()
		out = append(out, strings.TrimPrefix(p, dir)+" "+i.Mode().String()+" "+string(b))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

// Out and in again changes no file of the organisation, and no key is more
// readable than it was; while it is out nothing finds it, and it refuses
// another beside it.
func TestKeepAndResumeChangeNothing(t *testing.T) {
	t.Parallel()
	cfg := t.TempDir()
	org := orgissuer.Dir(cfg)
	orgclitest.WriteOrg(t, org, "ops")
	before := tree(t, org)
	if k, err := Read(cfg); k != nil || err != nil {
		t.Fatalf("signed in: %+v %v", k, err)
	}
	if !ServesIssuer(cfg) {
		t.Fatal("no issuer")
	}
	n := Note{Account: "ann@example.com", Relay: "nfltr.xyz", Machine: "mac", Service: true, UpFile: "/x/up.yaml"}
	if err := Keep(t.Context(), cfg, n); err != nil {
		t.Fatal(err)
	}
	if ServesIssuer(cfg) || orgissuer.Exists(org) {
		t.Fatal("the organisation is still where every command reads it")
	}
	if got := tree(t, Dir(cfg)); !slices.Equal(got, before) {
		t.Fatalf("signed out: %q\nwas %q", got, before)
	}
	k, err := Read(cfg)
	if err != nil || k.Note != n || k.OrgID == "" || k.IssuerEnds.IsZero() {
		t.Fatalf("%+v %v", k, err)
	}
	if err := Refuse(cfg); err == nil || !strings.Contains(err.Error(), "ann@example.com") || !strings.Contains(err.Error(), "nfltr login") {
		t.Fatalf("refusal: %v", err)
	}
	if err := Resume(cfg); err != nil {
		t.Fatal(err)
	}
	if got := tree(t, org); !slices.Equal(got, before) {
		t.Fatalf("signed in again: %q\nwas %q", got, before)
	}
	if !ServesIssuer(cfg) || Refuse(cfg) != nil {
		t.Fatal("not signed in again")
	}
}

// Nothing is moved while a process serves the organisation (SignOut.tla
// SignedOutIsSilent), nor over one that is signed out (NothingLost).
func TestKeepRefuses(t *testing.T) {
	t.Parallel()
	cfg := t.TempDir()
	org := orgissuer.Dir(cfg)
	orgclitest.WriteOrg(t, org, "ops")
	free, err := orgenrol.HoldServeLock(t.Context(), org)
	if err != nil {
		t.Fatal(err)
	}
	over, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Keep(over, cfg, Note{}); !errors.Is(err, ErrServing) || !orgissuer.Exists(org) {
		t.Fatalf("moved while it is served: %v", err)
	}
	free()
	if err := os.Mkdir(Dir(cfg), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Keep(t.Context(), cfg, Note{}); err == nil || !orgissuer.Exists(org) {
		t.Fatalf("moved over another: %v", err)
	}
}

// Resume puts nothing over an organisation, and sets aside what a program left
// there with none.
func TestResumeOverwritesNothing(t *testing.T) {
	t.Parallel()
	for _, other := range []bool{true, false} {
		cfg := t.TempDir()
		org := orgissuer.Dir(cfg)
		orgclitest.WriteOrg(t, org, "ops")
		if err := Keep(t.Context(), cfg, Note{}); err != nil {
			t.Fatal(err)
		}
		if other {
			orgclitest.WriteOrg(t, org, "theirs")
		} else if err := os.MkdirAll(filepath.Join(org, "machine"), 0o700); err != nil {
			t.Fatal(err)
		} else if err := os.WriteFile(filepath.Join(org, "machine", "left"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		was := tree(t, org)
		err := Resume(cfg)
		if other {
			if err == nil || !slices.Equal(tree(t, org), was) {
				t.Fatalf("put over another: %v", err)
			}
			continue
		}
		left, _ := filepath.Glob(org + ".left-*")
		if err != nil || !orgissuer.Exists(org) || len(left) != 1 || !slices.Equal(tree(t, left[0]), was) {
			t.Fatalf("%v, set aside %v", err, left)
		}
	}
}

// One that cannot be read is never taken for none.
func TestDamagedIsNotNone(t *testing.T) {
	t.Parallel()
	cfg := t.TempDir()
	if err := os.Mkdir(Dir(cfg), 0o700); err != nil {
		t.Fatal(err)
	}
	if k, err := Read(cfg); k != nil || err == nil {
		t.Fatalf("%+v %v", k, err)
	}
	if Refuse(cfg) == nil {
		t.Fatal("not refused")
	}
}

// relaySays answers GET and POST as the relay does.
type relaySays struct {
	account, org string
	get, post    error
	asked        any // the POST's body
}

func (r *relaySays) Do(method, _ string, body, out any) error {
	if method == http.MethodPost {
		r.asked = body
		return r.post
	}
	if r.get != nil {
		return r.get
	}
	return json.Unmarshal(fmt.Appendf(nil, `{"account":%q,"org_id":%q}`, r.account, r.org), out)
}

// Whose session takes it back (SignOut.tla OnlyItsOwner): one of the account it
// was signed out of, by the relay's word, and never by a word it did not give.
func TestOwns(t *testing.T) {
	t.Parallel()
	no := func(status int, text string) error {
		return fleetapi.NewStatusError(status, errors.New(text))
	}
	personless := no(403, "admin_required: this machine is linked to no person")
	k := &Kept{OrgID: "o-1", Note: Note{Account: "ann@example.com", Relay: "nfltr.xyz"}}
	for name, c := range map[string]struct {
		host      string
		r         relaySays
		mine, err bool
	}{
		"its organisation":        {"nfltr.xyz", relaySays{account: "ann@example.com", org: "o-1"}, true, false},
		"its account":             {"nfltr.xyz", relaySays{account: "ann@example.com"}, true, false},
		"its account, another's":  {"nfltr.xyz", relaySays{account: "ann@example.com", org: "o-2"}, false, false},
		"somebody else":           {"nfltr.xyz", relaySays{account: "bob@example.com"}, false, false},
		"the name, another relay": {"relay.lan", relaySays{account: "ann@example.com"}, false, false},
		"nobody":                  {"nfltr.xyz", relaySays{}, false, false},
		"bound to it":             {"nfltr.xyz", relaySays{get: personless, post: no(403, "refused: the organisation certificate: x509: malformed")}, true, false},
		"bound to another":        {"nfltr.xyz", relaySays{get: personless, post: no(403, "refused: the organisation is bound to another account")}, false, false},
		"another refusal":         {"nfltr.xyz", relaySays{get: personless, post: no(403, "no")}, false, true},
		"root not known":          {"nfltr.xyz", relaySays{get: personless, post: no(503, "the organisation certificate: ")}, false, true},
		"offline":                 {"nfltr.xyz", relaySays{get: errors.New("offline")}, false, true},
		"no accounts, its relay":  {"nfltr.xyz", relaySays{get: no(404, "")}, true, false},
		"no accounts, another":    {"relay.lan", relaySays{get: no(404, "")}, false, true},
	} {
		if _, mine, err := k.Owns(&c.r, c.host); mine != c.mine || (err != nil) != c.err {
			t.Errorf("%s: %v %v", name, mine, err)
		}
		if b, _ := json.Marshal(c.r.asked); c.r.asked != nil && string(b) != `{"org":{"org_id":"o-1"}}` {
			t.Errorf("%s: it sent more than the organisation's id: %s", name, b)
		}
	}
	if _, mine, _ := (&Kept{OrgID: "o-1", Note: Note{Relay: "r"}}).Owns(&relaySays{}, "r"); mine {
		t.Error("nobody's session took it")
	}
	// At a relay of one's own the account is named by the code.
	if err := (&Kept{Note: Note{Account: "m-1", Machine: "mac"}}).SomebodyElse("m-2"); !strings.Contains(err.Error(), "--name mac --account m-1") {
		t.Errorf("no way back at a relay of one's own: %v", err)
	}
}

// The people and machines named in the question: the owner's by its name, a
// person's by the person, one that ran out within the grace too; not this
// computer's own, nor one that was removed.
func TestOthers(t *testing.T) {
	t.Parallel()
	cfg := t.TempDir()
	orgclitest.WriteOrg(t, orgissuer.Dir(cfg), "ops")
	got, err := Others(cfg, time.Now())
	if err != nil || len(got) != 0 {
		t.Fatalf("an organisation of one: %v %v", got, err)
	}
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	issued := func(name, person string, end time.Duration) orgpki.Entry {
		return orgpki.Entry{Act: orgpki.ActIssued, Name: name, Person: person, NotAfter: now.Add(end)}
	}
	got = othersIn([]orgpki.Entry{
		issued("mac", "owner", time.Hour), issued("nas", "owner", -time.Hour), issued("gone", "owner", time.Hour),
		issued("a1", "ann@example.org", time.Hour), issued("a2", "ann@example.org", time.Hour),
		issued("b", "bob@example.org", time.Hour), issued("lapsed", "", -200*24*time.Hour), issued("back", "", -200*24*time.Hour),
		{Act: orgpki.ActRenewed, Name: "back", NotAfter: now.Add(time.Hour)},
		{Act: orgpki.ActToken, Name: "unused-code", NotAfter: now.Add(time.Hour)},
		{Act: orgpki.ActRevoked, Name: "gone"}, {Act: orgpki.ActRevoked, Person: "bob@example.org"},
	}, "owner", "mac", now)
	if want := []string{"ann@example.org", "back", "nas"}; !slices.Equal(got, want) {
		t.Fatalf("others %v, want %v", got, want)
	}
}

// A machine whose certificate ran out while the organisation was signed out is
// renewed by the issuer that came back, as if it had never been away
// (SignOut.tla GetsInAgain); while it is out there is no issuer to open.
func TestRanOutMeanwhileIsRenewed(t *testing.T) {
	t.Parallel()
	cfg := t.TempDir()
	org := orgissuer.Dir(cfg)
	orgclitest.WriteOrg(t, org, "ops")
	issuer := func(act func(*orgpki.Issuer) ([]byte, error)) []byte {
		t.Helper()
		s, err := orgissuer.LockExisting(org)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Unlock()
		iss, err := s.Open()
		if err != nil {
			t.Fatal(err)
		}
		der, err := act(iss)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	now := time.Now()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "nas"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := issuer(func(i *orgpki.Issuer) ([]byte, error) {
		tok, err := i.MakeToken("nas", []string{"ops"}, "", time.Hour, now)
		if err != nil {
			return nil, err
		}
		req, err := orgpki.NewEnrolRequest(tok, csr)
		if err != nil {
			return nil, err
		}
		return i.Enrol(req, now)
	})
	if err := Keep(t.Context(), cfg, Note{}); err != nil {
		t.Fatal(err)
	}
	if _, err := orgissuer.LockExisting(org); !errors.Is(err, orgissuer.ErrNoOrganisation) {
		t.Fatalf("an issuer to ask while it is out: %v", err)
	}
	if err := Resume(cfg); err != nil {
		t.Fatal(err)
	}
	issuer(func(i *orgpki.Issuer) ([]byte, error) {
		return i.Renew(orgpki.NewRenewRequest(cert, key, csr), now.Add(9*orgpki.MachineLife))
	})
}
