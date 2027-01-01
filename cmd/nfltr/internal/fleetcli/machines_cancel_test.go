// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetcli

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
)

func says(t *testing.T, what, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Fatalf("%s:\n got %q\nwant it to say %q", what, got, w)
		}
	}
}

// cancel takes a code's id, never its text; codes and joined off an
// organisation name where they run. Each refusal names the next command,
// and nothing is changed.
func TestMachinesCancelCodesAndJoinedRefusals(t *testing.T) {
	//serial: t.Setenv names the config directory
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
	var out, errb bytes.Buffer
	if code := machinesCancel([]string{"nfltr-join-v1.AAAA"}, &out, &errb); code != 2 {
		t.Fatalf("a code's text as the argument: exit %d", code)
	}
	says(t, "a code's text as the argument", errb.String(), "a code's text is never an argument", "nfltr machines codes shows each open code's id, then nfltr machines cancel CODE-ID", "nothing was changed")
	for _, args := range [][]string{nil, {""}, {"--code-file", "x"}, {"a", "b"}} {
		errb.Reset()
		if code := machinesCancel(args, &out, &errb); code != 2 {
			t.Fatalf("cancel %q: exit %d", args, code)
		}
		says(t, "cancel with no id", errb.String(), "nfltr machines codes shows each open code's id, then nfltr machines cancel CODE-ID", "nothing was changed")
	}
	errb.Reset()
	if code := machinesCancel([]string{"0123abcd"}, &out, &errb); code != 1 {
		t.Fatalf("cancel off an organisation: exit %d", code)
	}
	says(t, "cancel off an organisation", errb.String(), "this machine is in no organisation: run nfltr machines cancel 0123abcd on a machine in it")
	errb.Reset()
	if code := machinesCodes(nil, &out, &errb); code != 1 {
		t.Fatalf("codes off an organisation: exit %d", code)
	}
	says(t, "codes off an organisation", errb.String(), "this machine is in no organisation: run nfltr machines codes on a machine in it")
	errb.Reset()
	if code := machinesCodes([]string{"extra"}, &out, &errb); code != 2 || !strings.Contains(errb.String(), "nfltr machines codes [--json]") {
		t.Fatalf("codes usage: %d %q", code, errb.String())
	}
	errb.Reset()
	if code := machinesJoined([]string{"phone-2"}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "nfltr machines joined reads the member log on a machine in it") {
		t.Fatalf("joined off an organisation: %d %q", code, errb.String())
	}
	errb.Reset()
	if code := machinesJoined(nil, &out, &errb); code != 2 || !strings.Contains(errb.String(), "nfltr machines joined <name>") {
		t.Fatalf("joined usage: %d %q", code, errb.String())
	}
	if out.Len() != 0 {
		t.Fatalf("a refusal printed to stdout: %q", out.String())
	}
}

// cancel's success says what the code no longer does and the next step.
func TestMachinesCancelledLine(t *testing.T) {
	if got, want := cancelledLine(orgcli.Cancelled{ID: "0123abcd4567", Names: []string{"phone-2"}}), "cancelled: code 0123abcd4567 joins no machine; for a new one: nfltr machines add phone-2"; got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if got, want := cancelledLine(orgcli.Cancelled{ID: "0123abcd4567", Names: []string{"ci-*"}, Joined: []string{"ci-1", "ci-2"}}), "cancelled: code 0123abcd4567 joins no further machine; ci-1, ci-2 joined with it before and stay (to remove one: nfltr machines revoke ci-1)"; got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	// A name ending in * is quoted: a shell would expand it. The * alone
	// (a code of an older nfltr) is no name nfltr machines add takes.
	for name, want := range map[string]string{"ci-*": "nfltr machines add 'ci-*'", "*": "nfltr machines add NAME"} {
		if got := addAgain(orgcli.Cancelled{Names: []string{name}}); got != want {
			t.Fatalf("again for %q: got %q, want %q", name, got, want)
		}
	}
}

// codes lists each open code: its id, its maker, what it gives, the
// machines it still joins and its end; with none it names the command
// that makes one.
func TestMachinesCodesListing(t *testing.T) {
	//serial: the reader of the open codes is a package variable
	end := time.Date(2026, 12, 24, 10, 15, 0, 0, time.UTC)
	rows := []orgcli.CodeRow{
		{ID: "0123abcd4567", Maker: "laptop-1", Names: []string{"web-3"}, Groups: []string{"web"}, Left: 1, Expires: end},
		{ID: "89ab0123cdef", Maker: "owner", Names: []string{"ci-*"}, Groups: []string{"ci"}, May: []string{"enrol"}, Left: 7, Expires: end.Add(24 * time.Hour)},
	}
	defer func(f func(time.Time) ([]orgcli.CodeRow, error)) { openCodes = f }(openCodes)
	openCodes = func(time.Time) ([]orgcli.CodeRow, error) { return rows, nil }
	var out, errb bytes.Buffer
	if code := machinesCodes(nil, &out, &errb); code != 0 {
		t.Fatalf("codes: exit %d: %s", code, errb.String())
	}
	want := "CODE          MADE BY   NAMES  GROUPS  MAY    LEFT  ENDS\n" +
		"0123abcd4567  laptop-1  web-3  web     -      1     2026-12-24T10:15:00Z\n" +
		"89ab0123cdef  owner     ci-*   ci      enrol  7     2026-12-25T10:15:00Z\n" +
		"To end one: nfltr machines cancel CODE\n"
	if out.String() != want {
		t.Fatalf("codes:\n%s\nwant:\n%s", out.String(), want)
	}
	out.Reset()
	if code := machinesCodes([]string{"--json"}, &out, &errb); code != 0 || !strings.Contains(out.String(), `"uses_left": 7`) {
		t.Fatalf("codes --json: %d %s", code, out.String())
	}
	rows, out = nil, bytes.Buffer{}
	if code := machinesCodes(nil, &out, &errb); code != 0 || out.String() != "no open codes; to add a machine: nfltr machines add NAME\n" {
		t.Fatalf("no codes: %d %q", code, out.String())
	}
	openCodes = func(time.Time) ([]orgcli.CodeRow, error) { return nil, errors.New("the issuer is off") }
	if code := machinesCodes(nil, &out, &errb); code != 1 || !strings.Contains(errb.String(), "nfltr machines codes: the issuer is off") {
		t.Fatalf("codes failing: %d %q", code, errb.String())
	}
}

// What add says of the code it made, and the next step.
func TestMachinesAddSaysWhatTheCodeGives(t *testing.T) {
	//serial: the terminal question is a package variable
	one := orgcli.CodeMade{ID: "0123abcd4567", Name: "web-3", Groups: []string{"web"}, Uses: 1, TTL: orgcli.JoinBundleTTL}
	if got, want := madeLine(one), "web-3 joins group web: it uses and serves what your access rules allow. It has no admin powers; --may admin gives them."; got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if got, want := nextLine(one), "On web-3, run nfltr join and paste this code. It works once, within 15 minutes. To end it before: nfltr machines cancel 0123abcd4567"; got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if qs := widenings(one); len(qs) != 0 {
		t.Fatalf("the default code asks %q", qs)
	}
	wide := orgcli.CodeMade{ID: "89ab0123cdef", Name: "ci-*", Groups: []string{"ci"}, May: []string{"admin", "enrol"}, Uses: 5, TTL: 24 * time.Hour}
	if got, want := madeLine(wide), "A machine named ci-... joins group ci and may administer the organisation, add machines for you."; got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if got, want := nextLine(wide), "On each machine, signed in to the relay (nfltr login --join - signs in and joins), run nfltr join --machine NAME and paste this code. It works for 5 machines, within 24h0m0s. To end it before: nfltr machines cancel 89ab0123cdef"; got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	prefix := wide
	prefix.Uses = 1
	says(t, "a wide code for one machine", nextLine(prefix), "On the machine, signed in to the relay", "It works for one machine, within 24h0m0s.")
	long := one
	long.TTL = time.Hour
	says(t, "a longer single code", nextLine(long), "It works once, within 1h0m0s.", "Its relay enrolment lasts 15 minutes: after that the new machine signs in first (nfltr login --join -).")
	want := []string{
		"--may admin,enrol: a machine that joins with this code may admin (administer the organisation), enrol (add machines) for you.",
		"--uses 5: whoever holds this code joins up to 5 machines with it, not one.",
		"--ttl 24h0m0s: this code works for 24h0m0s, not 15 minutes.",
		"ci-*: a machine that joins with this code takes any name beginning ci-.",
	}
	if got := widenings(wide); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("widenings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// Each widening asks once; a no makes nothing; no terminal refuses,
	// naming --yes; --yes asks nothing.
	defer func(f func(string) (bool, error)) { confirmAt = f }(confirmAt)
	var asked []string
	answer, fail := true, error(nil)
	confirmAt = func(q string) (bool, error) { asked = append(asked, q); return answer, fail }
	if err := confirmWider(wide, false, io.Discard); err != nil || len(asked) != 4 {
		t.Fatalf("four widenings: %v, asked %q", err, asked)
	}
	for i, q := range asked {
		if q != want[i]+" Hand that on? [y/N] " {
			t.Fatalf("question %d: %q", i, q)
		}
	}
	asked, answer = nil, false
	if err := confirmWider(wide, false, io.Discard); !errors.Is(err, orgcli.ErrNotConfirmed) || len(asked) != 1 {
		t.Fatalf("a no: %v after %d questions, want nothing made after the first", err, len(asked))
	}
	asked, fail = nil, errors.New("standard input is not a terminal")
	err := confirmWider(wide, false, io.Discard)
	if err == nil {
		t.Fatal("a wide code was made with no terminal and no --yes")
	}
	says(t, "no terminal", err.Error(), want[0], "That asks at a terminal, and none is attached", "pass --yes; nothing was made")
	asked = nil
	if err := confirmWider(wide, true, io.Discard); err != nil || len(asked) != 0 {
		t.Fatalf("--yes: %v, asked %q", err, asked)
	}
	if err := confirmWider(one, false, io.Discard); err != nil || len(asked) != 0 {
		t.Fatalf("the default code: %v, asked %q", err, asked)
	}
}
