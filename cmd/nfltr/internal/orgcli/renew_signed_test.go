// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// movedOrg is an organisation whose root stayed on old and whose issuer
// moved to nw, its log at old naming the group web only.
func movedOrg(t *testing.T) (old, nw *harness) {
	t.Helper()
	old, nw = newHarness(t), newHarness(t)
	root := old.initRoot("--groups", "web", "--recovery-out", filepath.Join(old.tmp, "rec.key"))
	_, out, _ := nw.run("", "move", "receive", "--root", root, "--from", os.DevNull)
	file := filepath.Join(old.tmp, "move.bundle")
	old.run("", "move", "send", "--to", strings.Fields(out)[2], "--out", file)
	nw.ok("move", "receive", "--root", root, "--from", file)
	return old, nw
}

// signAt is one remote renewal days after the last: nw's request (for
// groups, its own when empty), old's nfltr org issuer sign with sign's
// further arguments, and nw's install of the answer once it is signed.
func signAt(t *testing.T, old, nw *harness, days int, groups string, sign ...string) (int, string) {
	t.Helper()
	nw.setNow(nw.clock().Add(time.Duration(days) * 24 * time.Hour))
	old.setNow(nw.clock())
	req, ans := filepath.Join(nw.tmp, "req.json"), filepath.Join(nw.tmp, "ans.json")
	args := []string{"issuer", "renew", "--request-out", req}
	if groups != "" {
		args = append(args, "--groups", groups)
	}
	nw.ok(args...)
	code, _, errs := old.run("", append([]string{"issuer", "sign", "--request", req, "--answer-out", ans}, sign...)...)
	if code == 0 {
		nw.ok("issuer", "renew", "--answer", ans)
	}
	return code, errs
}

// A group the root signed after the issuer moved away is not in the
// root's machine's own log. A renewal that asks for the same groups again
// changes nothing, so it is signed without --groups; one that differs
// from the last certificate signed is refused, and says what differs.
func TestRemoteRenewalComparesWithTheLastSigned(t *testing.T) {
	t.Parallel()
	old, nw := movedOrg(t)
	if code, errs := signAt(t, old, nw, 1, "web,db"); code != 1 || !strings.Contains(errs, "adds db") {
		t.Fatalf("a new group, nothing signed here yet: exit %d %q, want it refused naming db", code, errs)
	}
	if code, errs := signAt(t, old, nw, 0, "web,db", "--groups", "web,db"); code != 0 {
		t.Fatalf("the new group named: exit %d %q", code, errs)
	}
	code, errs := signAt(t, old, nw, 22, "")
	if code != 0 || !strings.Contains(errs, "nothing changed since the newest certificate of it on record here") {
		t.Fatalf("an unchanged renewal: exit %d %q, want it signed without --groups, and saying nothing changed", code, errs)
	}
	code, errs = signAt(t, old, nw, 1, "web,db,ops")
	for _, w := range []string{"adds ops", "db,web", "--groups db,ops,web"} {
		if code != 1 || !strings.Contains(errs, w) {
			t.Fatalf("a group no certificate holds: exit %d %q, want it refused with %q", code, errs, w)
		}
	}
	// A group left out is a narrower policy: signed, and said. It is new
	// again from then on.
	if code, errs = signAt(t, old, nw, 1, "web"); code != 0 || !strings.Contains(errs, "db no longer in it") {
		t.Fatalf("a renewal without db: exit %d %q, want it signed, naming what it drops", code, errs)
	}
	if code, errs = signAt(t, old, nw, 1, "web,db"); code != 1 || !strings.Contains(errs, "adds db") {
		t.Fatalf("db again, after a certificate without it: exit %d %q, want it refused", code, errs)
	}
}

// A signed-issuers.pem whose newest entry does not check cannot say what
// the root last signed: the renewal is refused, with the way on, until the
// person names every group; from then on the file's newest entry checks
// and an unchanged renewal is signed again.
func TestRemoteRenewalWithADamagedRecord(t *testing.T) {
	t.Parallel()
	old, nw := movedOrg(t)
	if code, errs := signAt(t, old, nw, 1, "web,db", "--groups", "web,db"); code != 0 {
		t.Fatalf("exit %d %q", code, errs)
	}
	path := filepath.Join(old.env.dir, orgissuer.SignedFile)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data[:len(data)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	code, errs := signAt(t, old, nw, 1, "")
	for _, w := range []string{orgissuer.SignedFile, "nothing was signed", "--groups db,web"} {
		if code != 1 || !strings.Contains(errs, w) {
			t.Fatalf("a cut record: exit %d %q, want it refused with %q", code, errs, w)
		}
	}
	if code, errs = signAt(t, old, nw, 0, "", "--groups", "db,web"); code != 0 {
		t.Fatalf("a cut record, every group named: exit %d %q", code, errs)
	}
	if code, errs = signAt(t, old, nw, 1, ""); code != 0 {
		t.Fatalf("unchanged after the named renewal: exit %d %q", code, errs)
	}
}

// A renewal asks for a key and groups, and nothing else: a request that
// names another key, or a power, is refused whatever the person names.
func TestRemoteRenewalAsksForNoKeyOrPower(t *testing.T) {
	t.Parallel()
	old, nw := movedOrg(t)
	if code, errs := signAt(t, old, nw, 1, "web,db", "--groups", "web,db"); code != 0 {
		t.Fatalf("exit %d %q", code, errs)
	}
	nw.setNow(nw.clock().Add(24 * time.Hour))
	old.setNow(nw.clock())
	req := filepath.Join(nw.tmp, "req.json")
	nw.ok("issuer", "renew", "--request-out", req)
	data, err := os.ReadFile(req)
	if err != nil {
		t.Fatal(err)
	}
	var r orgpki.IssuerRenewalRequest
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	r.Key = make([]byte, len(r.Key))
	otherKey, _ := json.Marshal(r)
	for want, body := range map[string][]byte{
		"names another issuer key": otherKey,
		`unknown field "may"`:      []byte(strings.Replace(string(data), "{", `{"may":["admin"],`, 1)),
	} {
		if err := os.WriteFile(req, body, 0o600); err != nil {
			t.Fatal(err)
		}
		for _, sign := range [][]string{nil, {"--groups", "web,db"}} {
			code, out, errs := old.run("", append([]string{"issuer", "sign", "--request", req}, sign...)...)
			if code == 0 || out != "" || !strings.Contains(errs, want) {
				t.Errorf("sign %v: exit %d, answer %q, %q; want it refused with %q", sign, code, out, errs, want)
			}
		}
	}
}

// nfltr access approve compares as nfltr org issuer sign does: with a
// record that does not check it asks for no approval and names the command
// that takes the groups.
func TestApproveRenewWithADamagedRecord(t *testing.T) {
	t.Parallel()
	h, ty, relay, org := renewSetup(t)
	if err := os.WriteFile(filepath.Join(h.env.dir, orgissuer.SignedFile), []byte("cut"), 0o600); err != nil {
		t.Fatal(err)
	}
	renewRefused(t, h, ty, relay, org, "nfltr org issuer renew --request-out FILE on the issuer's machine")
}
