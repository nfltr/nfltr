// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agentsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// soloOrg is nfltr login's organisation of one in h (this machine,
// laptop, its only member) and its id.
func soloOrg(t *testing.T, h *harness) string {
	t.Helper()
	h.setNow(time.Now())
	box := newMemBox()
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	h.env.self = func() (string, error) { return "laptop", nil }
	if code, _, errs := h.run("", "init"); code != 0 {
		t.Fatalf("init: exit %d\n%s", code, errs)
	}
	held := heldOrg(h.env.dir)
	if held == "" {
		t.Fatal("init made no organisation")
	}
	return held
}

// orgBindRelay is a relay account holding org (GET OrgBindPath) whose DELETE
// answers del; it counts the DELETEs.
type orgBindRelay struct {
	org     string
	del     error
	deletes []string
}

func (*orgBindRelay) RelayName() (string, error) { return "relay.example.com", nil }

func (r *orgBindRelay) Do(method, path string, _, out any) error {
	if method == http.MethodDelete {
		r.deletes = append(r.deletes, path)
		if r.del == nil {
			r.org = ""
		}
		return r.del
	}
	return relayFunc(func(_, _ string, out any) error {
		*(out.(*struct {
			OrgID *string `json:"org_id"`
		})) = struct {
			OrgID *string `json:"org_id"`
		}{&r.org}
		return nil
	}).Do(method, path, nil, out)
}

func replaceEnv(h *harness, r *orgBindRelay, confirm func(string) (bool, error)) (env, *bytes.Buffer) {
	var errb bytes.Buffer
	e := h.env
	e.stdout, e.stderr, e.confirm = &bytes.Buffer{}, &errb, confirm
	e.relay = func() (relayAPI, error) { return r, nil }
	return e, &errb
}

// Each refusal of the replace changes nothing (the organisation stays,
// the relay is asked no release) and names its way on.
func TestReplaceRefusals(t *testing.T) {
	yes := func(string) (bool, error) { return true, nil }
	for _, c := range []struct {
		name    string
		confirm func(string) (bool, error)
		del     error
		setup   func(h *harness)
		want    string
		deletes int
	}{
		{name: "no terminal, no flag", want: "nfltr join --replace-org"},
		{name: "no terminal attached", confirm: func(string) (bool, error) { return false, errors.New("no tty") }, want: "nfltr join --replace-org"},
		{name: "declined", confirm: func(string) (bool, error) { return false, nil }, want: "not replaced: nothing was changed"},
		{name: "an open code", confirm: yes, setup: func(h *harness) { h.ok("token", "--name", "db-1", "--group", "all") }, want: "a code entry in its member log"},
		{name: "another machine", confirm: yes, setup: func(h *harness) {
			h.enrol(strings.TrimSpace(h.ok("token", "--name", "db-1", "--group", "all")), "db-1")
		}, want: "machine db-1 was enrolled"},
		{name: "the relay finds another machine", confirm: yes, del: fleetapi.NewStatusError(http.StatusConflict, errors.New("org_not_empty: machine phone is enrolled in this account")), want: "org_not_empty: machine phone", deletes: 1},
		{name: "a relay too old to check", confirm: yes, del: fleetapi.NewStatusError(http.StatusMethodNotAllowed, errors.New("method not allowed")), want: "older than this nfltr", deletes: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			held := soloOrg(t, h)
			if c.setup != nil {
				c.setup(h)
			}
			r := &orgBindRelay{org: held, del: c.del}
			e, _ := replaceEnv(h, r, c.confirm)
			aside, _, err := prepareReplace(e, "o-team", false)
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "nothing was changed") {
				t.Fatalf("got %q, %v; want a refusal naming %q", aside, err, c.want)
			}
			if len(r.deletes) != c.deletes || heldOrg(h.env.dir) != held {
				t.Fatalf("a refusal changed something: deletes %q, org %q", r.deletes, heldOrg(h.env.dir))
			}
			if _, err := os.Stat(replacedDir(h.tmp, held)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refusal made the replaced directory: %v", err)
			}
		})
	}
}

// An empty organisation of one, confirmed: the relay releases it, the new
// one joins beside it and the swap keeps the old root, issuer, recovery
// key and relay credential aside; a stop between the renames is finished
// by the next join, and a rerun after the release asks the relay nothing.
func TestReplaceSoloOrg(t *testing.T) {
	h := newHarness(t)
	t.Setenv("HOME", h.tmp)
	held := soloOrg(t, h)
	key, err := machinecert.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := machinecert.SaveKey(filepath.Join(h.tmp, "machine.key"), key); err != nil {
		t.Fatal(err)
	}
	relayKey, err := os.ReadFile(filepath.Join(h.tmp, "machine.key"))
	if err != nil {
		t.Fatal(err)
	}
	r := &orgBindRelay{org: held}
	var asked string
	e, errb := replaceEnv(h, r, func(q string) (bool, error) { asked = q; return true, nil })
	aside, again, err := prepareReplace(e, "o-team", false)
	if err != nil || aside != replacedDir(h.tmp, held) || !again {
		t.Fatalf("replace: %q %v %v\n%s", aside, again, err, errb)
	}
	if !strings.Contains(asked, held) || !strings.Contains(asked, aside) || len(r.deletes) != 1 || r.deletes[0] != orgBindPath+"?org="+held {
		t.Fatalf("asked %q, deletes %q", asked, r.deletes)
	}
	if b, err := os.ReadFile(filepath.Join(aside, "relay-machine.key")); err != nil || !bytes.Equal(b, relayKey) {
		t.Fatalf("the relay credential is not kept: %q %v", b, err)
	}
	// A rerun (stopped before the join): the relay holds none now; no
	// second release, the same directory.
	if again2, _, err := prepareReplace(e, "o-team", false); err != nil || again2 != aside || len(r.deletes) != 1 {
		t.Fatalf("rerun: %q %v, deletes %q", again2, err, r.deletes)
	}
	// A set-aside key a crash tore (before it was written durably): the
	// rerun refuses, naming the fix, and never keeps it as the old key.
	asideKey := filepath.Join(aside, "relay-machine.key")
	if err := os.WriteFile(asideKey, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := prepareReplace(e, "o-team", false); err == nil || !strings.Contains(err.Error(), "remove "+asideKey+" and run nfltr join again") {
		t.Fatalf("rerun over a torn set-aside key: %v", err)
	}
	if err := os.Remove(asideKey); err != nil {
		t.Fatal(err)
	}
	if _, _, err := prepareReplace(e, "o-team", false); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(asideKey); err != nil || !bytes.Equal(b, relayKey) {
		t.Fatalf("the old relay key set aside again: %q %v", b, err)
	}
	// The join's enrolment beside it (what cmdJoin writes), then a stop
	// between the swap's renames.
	joined := filepath.Join(h.env.dir+joiningSuffix, "machine")
	if err := os.MkdirAll(joined, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(joined, orgmachine.CertFile), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(h.env.dir, filepath.Join(aside, "org")); err != nil {
		t.Fatal(err)
	}
	resumeReplace(h.env.dir)
	if b, err := os.ReadFile(filepath.Join(h.env.dir, "machine", orgmachine.CertFile)); err != nil || string(b) != "new" {
		t.Fatalf("the stopped swap is not finished: %q %v", b, err)
	}
	if heldOrg(filepath.Join(aside, "org")) != held {
		t.Fatal("the old organisation is not kept aside")
	}
	// finishReplace on a whole swap: the recovery key goes aside too.
	recs := recoveryPlaces(h.tmp) // today's place and a login's before v2.1.145
	for _, p := range recs {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("rec"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Rename(h.env.dir, h.env.dir+joiningSuffix); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(aside, "org"), h.env.dir); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	restarted := false
	restartDaemon = func(io.Writer) { restarted = true }
	t.Cleanup(func() { restartDaemon = agentsvc.Restart })
	if err := finishReplace(h.env.dir, aside, &out); err != nil || !strings.Contains(out.String(), "kept in "+aside) || !restarted {
		t.Fatalf("finish: %v, daemon restarted %v\n%s", err, restarted, out.String())
	}
	for _, p := range recs {
		if _, err := os.Stat(filepath.Join(aside, filepath.Base(p))); err != nil {
			t.Fatalf("the recovery key is not kept aside: %v", err)
		}
	}
}

// A machine in the code's organisation already, or in none, is no
// replace.
func TestReplaceNothingToReplace(t *testing.T) {
	h := newHarness(t)
	if aside, _, err := prepareReplace(h.env, "o-team", false); aside != "" || err != nil {
		t.Fatalf("no organisation: %q %v", aside, err)
	}
	held := soloOrg(t, h)
	if aside, _, err := prepareReplace(h.env, held, false); aside != "" || err != nil {
		t.Fatalf("the same organisation: %q %v", aside, err)
	}
}
