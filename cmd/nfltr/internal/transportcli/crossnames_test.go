// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
)

// engineer is a vendor engineer's machine eng-1 in its own organisation,
// holding a direct grant of a customer's organisation (whose id it
// returns too) for each of the customer's names <machine>/<service>.
func engineer(t *testing.T, granted ...string) (eng *orgid.Identity, customer string) {
	t.Helper()
	now := time.Now()
	vendor, cust := orgmachinetest.New(t, now), orgmachinetest.New(t, now)
	dir, cdir := filepath.Join(t.TempDir(), "eng-1"), filepath.Join(t.TempDir(), "db-1")
	vendor.Enrol(t, dir, "eng-1", now, "ci")
	cust.Enrol(t, cdir, "db-1", now, "db")
	cert := func(file string) *x509.Certificate {
		data, err := os.ReadFile(filepath.Join(cdir, file))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := pem.Decode(data)
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	root, rec := cert(orgid.RootFile), cert(orgid.RecoveryFile)
	ver, err := orgid.NewVerifier(root, rec, orgid.Fingerprint(root), orgid.Fingerprint(rec))
	if err != nil {
		t.Fatal(err)
	}
	ver.Foreign()
	eng, err = orgid.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	customer = cust.Issuer.OrgID()
	if err := eng.TakeCrossOrg(customer, ver, cust.Issuer.Cert(), nil); err != nil {
		t.Fatal(err)
	}
	c, err := eng.Certificate()
	if err != nil {
		t.Fatal(err)
	}
	key, err := orglog.KeyID(c.Leaf.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range granted {
		where, svc, _ := strings.Cut(g, "/")
		act, _ := json.Marshal(orgid.GrantAct{OrgID: customer, VOrg: "v", Act: orgid.GrantApproveAct, ID: "r-" + where + svc, Where: "machine:" + where, Service: svc,
			Key: key, NB: now.Add(-time.Minute), Until: now.Add(time.Hour)})
		sa, _ := json.Marshal(orgid.SignedAct{Body: act})
		if err := eng.TakeDirectGrant(sa); err != nil {
			t.Fatal(err)
		}
	}
	return eng, customer
}

// ownRelay answers the lookups of an account whose one machine web-1
// serves ssh.
func ownRelay(_ context.Context, path string) ([]byte, int, error) {
	switch {
	case strings.HasPrefix(path, "/api/v1/machines/resolve?name=web-1"):
		return []byte(`{"id":"` + web1 + `","name":"web-1"}`), http.StatusOK, nil
	case strings.HasPrefix(path, "/api/v1/machines/resolve"):
		return []byte("not_found"), http.StatusNotFound, nil
	}
	return []byte(`{"agents":[{"agent_id":"` + web1 + `-web-1","services":[{"name":"ssh"}]}]}`), http.StatusOK, nil
}

// A name without an organisation is this machine's own organisation's,
// whatever grants of other organisations the machine holds: the own
// machine is dialled, and a name only a grant names is refused with the
// whole command that reaches it, never dialled. --org reaches it.
func TestABareNameIsNeverAnotherOrganisations(t *testing.T) {
	t.Parallel()
	eng, cust := engineer(t, "db-1/ssh", "web-1/ssh", "web-1/pg")
	n := &Names{Org: true, Get: ownRelay}
	n.HoldCross(eng)
	target := func(name, org string) (nfnet.Target, error) {
		t.Helper()
		d, err := ParseDest(name)
		if err != nil {
			t.Fatal(err)
		}
		if d, err = d.InOrg(org); err != nil {
			t.Fatal(err)
		}
		return n.Target(t.Context(), d)
	}
	for _, org := range []string{"", eng.OrgID()} { // --org with the own id is the own organisation too
		if got, err := target("web-1/ssh", org); err != nil || got.Org != "" || got.String() != "web-1.web-1/ssh" {
			t.Errorf("own web-1/ssh (--org %q), which the customer has and granted too: %+v, %v; want this account's agent", org, got, err)
		}
	}
	for name, want := range map[string]string{
		"db-1/ssh": "nfltr ssh --org " + cust + " db-1/ssh",  // only the customer has it
		"web-1/pg": "nfltr pipe --org " + cust + " web-1/pg", // own web-1 serves no pg; the customer's does
	} {
		got, err := target(name, "")
		if nfnet.CodeOf(err) != nfnet.CodeUsage || !strings.Contains(err.Error(), want) {
			t.Errorf("%s, which only a grant names: %+v, %v; want a refusal naming %q", name, got, err, want)
		}
		where, svc, _ := strings.Cut(name, "/")
		if got, err := target(name, cust); err != nil || got.Kind != nfnet.NameTarget || got.Org != cust || got.Where != where || got.Service != svc {
			t.Errorf("%s --org %s: %+v, %v; want it by name in that organisation", name, cust, got, err)
		}
	}
	// No grant: a plain not found.
	if _, err := target("db-2/ssh", ""); nfnet.CodeOf(err) != nfnet.CodeNotFound || strings.Contains(err.Error(), "--org") {
		t.Errorf("db-2/ssh, which nobody granted: %v, want not found", err)
	}
	if _, err := target("db-2/ssh", cust); nfnet.CodeOf(err) != nfnet.CodeNotFound || !strings.Contains(err.Error(), "holds no grant of organisation "+cust+" for db-2/ssh") {
		t.Errorf("db-2/ssh --org, no grant: %v", err)
	}
	// The own account's listing unread: that failure, never the customer's.
	down := &Names{Org: true, Get: func(context.Context, string) ([]byte, int, error) { return nil, 0, errors.New("no route") }}
	down.HoldCross(eng)
	d, _ := ParseDest("db-1/ssh")
	if got, err := down.Target(t.Context(), d); nfnet.CodeOf(err) != nfnet.CodeUnreachable {
		t.Errorf("db-1/ssh with the own listing unreachable: %+v, %v; want unreachable", got, err)
	}
	// A machine the relay refuses (its own organisation removed it) read no
	// grant either: that refusal, not advice to ask for a grant.
	removed := &Names{Org: true, Machine: true, Get: func(context.Context, string) ([]byte, int, error) { return nil, http.StatusUnauthorized, nil }}
	d.Org = cust
	d.Name.Where = "db-2"
	if got, err := removed.Target(t.Context(), d); !errors.Is(err, nfnet.ErrMachineRefused) {
		t.Errorf("db-2/ssh --org, no grant, from a removed machine: %+v, %v; want nfnet.ErrMachineRefused", got, err)
	}
	// Names with no relay to ask refuse every lookup, --org's too (a nil
	// Get panicked there).
	offline := &Names{Org: true}
	offline.HoldCross(eng)
	for _, org := range []string{"", cust} {
		d.Org = org
		if got, err := offline.Target(t.Context(), d); nfnet.CodeOf(err) != nfnet.CodeUsage {
			t.Errorf("db-2/ssh (--org %q) with no relay to ask: %+v, %v; want a usage error", org, got, err)
		}
	}
	var none *Names
	none.HoldCross(nil) // an nf1 address has no Names: nothing to hold
	(&Names{}).HoldCross(nil)
}

// A connect: mapping of nfltr up names the organisation as org:.
func TestConnectMappingNamesTheOrganisation(t *testing.T) {
	t.Parallel()
	c, err := ParseTCPConnectArgs([]string{"--org=o-abc", "db-1/pg"}, io.Discard)
	if err != nil || c.Target.Org != "o-abc" || c.Target.String() != "db-1/pg" {
		t.Errorf("org: o-abc: %+v, %v", c, err)
	}
	for _, args := range [][]string{{"--org=acme", "db-1/pg"}, {"--org=o-abc", "--plain", "db-1/pg"}} {
		if _, err := ParseTCPConnectArgs(args, io.Discard); err == nil || !strings.Contains(err.Error(), "--org") {
			t.Errorf("%q: %v, want a refusal", args, err)
		}
	}
}
