// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// nfltr org status shows the checkpoint's age and when it lapses, warns
// from 3 days old, when no admin machine renewed it (each renews from 3),
// and exits non-zero from 3 days before it lapses, and once it lapsed.
func TestStatusShowsTheCheckpoint(t *testing.T) {
	rk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	orgID, err := orgpki.OrgID(rk.Public())
	if err != nil {
		t.Fatal(err)
	}
	r1, _, _ := ed25519.GenerateKey(rand.Reader)
	r2, _, _ := ed25519.GenerateKey(rand.Reader)
	g, err := orgpki.MemberLogGenesis(rk, orgID, "test", [2]crypto.PublicKey{r1, r2}, at)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := firstCheckpoint(rk, [][]byte{g}, orglog.Numbers{Rules: 2}, at)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		after         time.Duration
		warn, problem string
	}{
		{orglog.CheckpointRenew - time.Minute, "", ""},
		{orglog.CheckpointRenew, "no admin machine has renewed", ""},
		{4 * 24 * time.Hour, "no admin machine has renewed", "no admin machine has renewed"},
		{orglog.MaxCheckpointLife, "has lapsed", "has lapsed"},
	} {
		var out bytes.Buffer
		warning, problems := checkpointStatus(&out, cp, orglog.Numbers{Rules: 2}, at.Add(c.after))
		if !strings.Contains(out.String(), "checkpoint signed 2026-11-30T12:00:00Z") || !strings.Contains(out.String(), "lapses 2026-12-07T12:00:00Z") {
			t.Fatalf("after %s: %q", c.after, out.String())
		}
		if !strings.Contains(warning, c.warn) || (c.warn == "") != (warning == "") {
			t.Fatalf("after %s: warning %q, want %q", c.after, warning, c.warn)
		}
		switch {
		case c.problem == "" && len(problems) != 0:
			t.Fatalf("after %s: %v", c.after, problems)
		case c.problem != "" && (len(problems) != 1 || !strings.Contains(problems[0].Error(), c.problem)):
			t.Fatalf("after %s: %v, want %q", c.after, problems, c.problem)
		}
	}
	var out bytes.Buffer
	if _, p := checkpointStatus(&out, nil, orglog.Numbers{}, at); len(p) != 1 || !strings.Contains(out.String(), "checkpoint: none") {
		t.Fatalf("none: %v %q", p, out.String())
	}
}

// nfltr machines revoke on the issuer's machine, which nfltr org init made the
// member log's admin, also signs the log's machine-remove: the checkpoint then bounds the revoke when the issuer and
// the relay both withhold it.
func TestRevokeRemovesFromTheLog(t *testing.T) {
	h, _ := fileHarness(t)
	h.setNow(time.Now())
	box := newMemBox()
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	h.env.self = func() (string, error) { return "home-server", nil }
	h.env.daemon = func(io.Writer) error { return nil }
	t.Chdir(h.tmp)
	if code, out, errs := h.run("", "init"); code != 0 {
		t.Fatalf("init: exit %d\n%s%s", code, out, errs)
	}
	tok := strings.TrimSpace(h.ok("token", "--name", "web-1", "--group", "all"))
	h.enrol(tok, "web-1")
	if !hasMachine(h.memberState(t), "web-1") {
		t.Fatal("web-1 is not in the member log")
	}
	if err := h.revoke("web-1"); err != nil {
		t.Fatal(err)
	}
	st := h.memberState(t)
	if hasMachine(st, "web-1") {
		t.Fatal("web-1 is still in the member log after its revoke")
	}
}

func hasMachine(st *orglog.State, name string) bool {
	for _, m := range st.Machines {
		if m.Machine == name {
			return true
		}
	}
	return false
}
