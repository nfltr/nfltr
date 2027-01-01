// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"testing"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/org/orgenrol"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
)

// addCode is nfltr machines add's machine code for name in groups, made
// on h's member machine.
func addCode(t *testing.T, h *harness, name, groups string) []byte {
	t.Helper()
	bundle, ok, err := mintLoginBundle(h.env, name, groups, h.clock())
	if err != nil || !ok {
		t.Fatalf("machines add %s: ok %v, %v", name, ok, err)
	}
	return []byte(FormatMachineCode(MachineCode{Join: []byte(bundle)}))
}

// joinWith joins a new machine with code, as nfltr join does.
func joinWith(t *testing.T, h *harness, code []byte) error {
	t.Helper()
	return joinInto(t, h, code, t.TempDir())
}

// joinInto is joinWith into machine directory dir.
func joinInto(t *testing.T, h *harness, code []byte, dir string) error {
	t.Helper()
	mc, err := ParseMachineCode(code)
	if err != nil {
		t.Fatal(err)
	}
	root, rec, tok, err := ParseJoinBundle(mc.Join)
	if err != nil {
		t.Fatal(err)
	}
	orgID, key, name, _, err := parseCode(tok)
	if err != nil {
		t.Fatal(err)
	}
	box, _ := h.env.mailbox()
	_, err = orgenrol.JoinByCode(t.Context(), transportcli.DeclareOrg(box, mailboxclient.ShareMember), dir, orgenrol.Pins{Root: root, Recovery: rec}, orgID, key, name, h.env.issuerWait+orgenrol.AnswerWait, h.clock)
	return err
}

// machines joined: not yet, joined, removed.
func TestMachinesJoined(t *testing.T) {
	h, _ := adminElsewhere(t, true)
	code := addCode(t, h, "phone-2", "all")
	if st, _, err := machineJoined(h.env, "phone-2"); err != nil || st != NotJoined {
		t.Fatalf("before the join: %v %v", st, err)
	}
	if err := joinWith(t, h, code); err != nil {
		t.Fatal(err)
	}
	if st, _, err := machineJoined(h.env, "phone-2"); err != nil || st != JoinedLive {
		t.Fatalf("joined: %v %v", st, err)
	}
	if _, err := revokeOrgName(h.env, "phone-2", h.clock()); err != nil {
		t.Fatal(err)
	}
	waitPublished(t, h, "phone-2", false)
	if st, _, err := machineJoined(h.env, "phone-2"); err != nil || st != JoinedRemoved {
		t.Fatalf("removed: %v %v", st, err)
	}
}
