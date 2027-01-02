// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"
)

// A machine code round-trips its parts, with and without
// a relay, and refuses anything else.
func TestMachineCodeRoundTrip(t *testing.T) {
	join := []byte("root sha256:aa\nrecovery sha256:bb\ntoken tok-x\n")
	for _, m := range []MachineCode{
		{Code: "enr_1", Join: join},
		{Join: join}, // from a relay you run: the organisation's half only
		{Code: "enr_1", Join: join, Relay: "relay.example:8443", Proxy: "https://relay.example:8444", Pin: "sha256:cc"},
	} {
		text := FormatMachineCode(m)
		if !strings.HasPrefix(text, MachineCodePrefix) || strings.ContainsAny(text, " \n") || !IsMachineCode([]byte(text+"\n")) {
			t.Fatalf("code %q", text)
		}
		got, err := ParseMachineCode([]byte(text + "\n"))
		if err != nil || got.Code != m.Code || got.Relay != m.Relay || got.Proxy != m.Proxy || got.Pin != m.Pin || !bytes.Equal(got.Join, join) {
			t.Fatalf("parsed %+v %v, want %+v", got, err, m)
		}
	}
	for _, bad := range []string{
		"invite nfltr-org-invite-v1.x",
		MachineCodePrefix + "!!",
		FormatMachineCode(MachineCode{Code: "enr_1", Join: []byte("root sha256:aa\n")}),
		FormatMachineCode(MachineCode{Code: "enr_1", Join: join, Relay: "relay.example:8443"}),
		MachineCodePrefix + "Y29kZSBlbnJfMQpldmlsIHgK", // "code enr_1\nevil x\n"
	} {
		if _, err := ParseMachineCode([]byte(bad)); err == nil {
			t.Errorf("parsed %q", bad)
		}
	}
	// A code from an nfltr before the checksum is still read; one whose
	// checksum does not match its lines is refused as damaged.
	old := MachineCodePrefix + base64.RawURLEncoding.EncodeToString(append(append([]byte{}, join...), "code enr_1\n"...))
	if got, err := ParseMachineCode([]byte(old)); err != nil || got.Code != "enr_1" || !bytes.Equal(got.Join, join) {
		t.Fatalf("a code without a checksum: %+v %v", got, err)
	}
	wrong := MachineCodePrefix + base64.RawURLEncoding.EncodeToString(append([]byte("sum 00000000\n"), join...))
	if _, err := ParseMachineCode([]byte(wrong)); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("a code whose checksum does not match: %v", err)
	}
}

// nfltr join reads a code or an invite at one prompt; a machine code goes
// to the caller's join (the relay enrolment, then the organisation's).
func TestJoinTakesAMachineCodeAtThePrompt(t *testing.T) {
	h := newHarness(t)
	code := FormatMachineCode(MachineCode{Code: "enr_1", Join: []byte("root sha256:aa\nrecovery sha256:bb\ntoken t\n")})
	var asked string
	var got []byte
	h.env.prompt = func(p string) ([]byte, error) { asked = p; return []byte(code), nil }
	h.env.joinCode = func(text []byte, _ bool, _ string, stdout, _ io.Writer) error {
		got = text
		_, _ = io.WriteString(stdout, "enrolled as desk\n")
		return nil
	}
	if c, out, errs := join(h.env, ""); c != 0 || out != "enrolled as desk\n" || string(got) != code {
		t.Fatalf("join: %d %q %s; joined with %q", c, out, errs, got)
	}
	if asked != "Paste the code or invite you were sent: " {
		t.Fatalf("prompt %q", asked)
	}
	h.env.joinCode = func([]byte, bool, string, io.Writer, io.Writer) error {
		return errors.New("the relay did not enrol this machine (above)")
	}
	if c, _, errs := join(h.env, code, "--code-file", "-"); c != 1 || !strings.Contains(errs, "nfltr join: the relay did not enrol") {
		t.Fatalf("a failed join: %d %s", c, errs)
	}
	// - at a terminal is that prompt too: read to its end, it waited
	// without a word for Ctrl+D after the paste.
	asked = ""
	h.env.typed = func(io.Reader) bool { return true }
	if join(h.env, "", "--code-file", "-"); asked != "Paste the code or invite you were sent: " {
		t.Fatalf("--code-file - at a terminal prompted %q", asked)
	}
	h.env.typed = nil
	if c, _, errs := join(h.env, "", code); c != 2 || !strings.Contains(errs, "never an argument") {
		t.Fatalf("a code on argv: %d %s", c, errs)
	}
}

// A relay code (nfltr-relay machines code; nfltr machines add with no
// organisation): the relay's half only, which nfltr join enrols with;
// with no relay address it is for the relay this nfltr uses by default;
// without a code it is no code.
func TestParseRelayCode(t *testing.T) {
	enc := func(s string) []byte {
		return []byte(MachineCodePrefix + base64.RawURLEncoding.EncodeToString([]byte(s)) + "\n")
	}
	m, err := ParseMachineCode(enc("code enr_1\nrelay relay.lan:8443\nproxy https://relay.lan:8444\npin ab12\n"))
	if err != nil || m.Join != nil || m.Code != "enr_1" || m.Relay != "relay.lan:8443" || m.Proxy != "https://relay.lan:8444" || m.Pin != "ab12" {
		t.Fatalf("relay code: %+v %v", m, err)
	}
	// The machine's name, when the code says it: on a line that starts
	// with a space, as every other such line passed over.
	named := MachineCode{Code: "enr_1", Relay: "relay.lan:8443", Proxy: "https://relay.lan:8444", Name: "eng-1"}
	if m, err := ParseMachineCode([]byte(FormatMachineCode(named))); err != nil || m.Name != "eng-1" || m.Code != "enr_1" {
		t.Fatalf("a code made for eng-1: %+v %v", m, err)
	}
	if m, err := ParseMachineCode(enc("code enr_1\nrelay r:1\nproxy https://r:2\n name eng-1\n later x\n")); err != nil || m.Name != "eng-1" {
		t.Fatalf("a line of a later nfltr: %+v %v", m, err)
	}
	if m, err := ParseMachineCode(enc("code enr_1\n")); err != nil || m.Join != nil || m.Code != "enr_1" || m.Relay != "" {
		t.Fatalf("a relay code for the default relay: %+v %v", m, err)
	}
	for _, s := range []string{"pin ab12\n", "relay relay.lan:8443\nproxy https://relay.lan:8444\n", "code enr_1\nrelay relay.lan:8443\n"} {
		if _, err := ParseMachineCode(enc(s)); err == nil {
			t.Errorf("%q was taken", s)
		}
	}
}

// A relay's sign-in link (nfltr-relay machines link):
// public, no code; nfltr join takes it as its argument, and a link that
// also carries a code, or only half a sign-in, is no link.
func TestRelayLinkIsAnArgument(t *testing.T) {
	enc := func(s string) string { return MachineCodePrefix + base64.RawURLEncoding.EncodeToString([]byte(s)) }
	link := enc("relay relay.lan:8443\nproxy https://relay.lan:8444\npin ab12\nsign-in https://idp.example.com\nclient nfltr-relay\n")
	m, err := ParseMachineCode([]byte(link))
	if err != nil || !m.IsRelayLink() || m.SignIn != "https://idp.example.com" || m.Client != "nfltr-relay" || m.Pin != "ab12" {
		t.Fatalf("link: %+v %v", m, err)
	}
	for _, s := range []string{
		"code enr_1\nrelay relay.lan:8443\nproxy https://relay.lan:8444\nsign-in https://idp.example.com\nclient nfltr-relay\n",
		"relay relay.lan:8443\nproxy https://relay.lan:8444\nsign-in https://idp.example.com\n",
	} {
		if _, err := ParseMachineCode([]byte(enc(s))); err == nil {
			t.Errorf("%q was taken", s)
		}
	}
	h := newHarness(t)
	var got []byte
	h.env.joinCode = func(text []byte, _ bool, _ string, _, _ io.Writer) error {
		got = text
		return nil
	}
	if c, _, errs := join(h.env, "", link); c != 0 || string(got) != link {
		t.Fatalf("join <link>: %d %s; joined with %q", c, errs, got)
	}
	if c, _, errs := join(h.env, "", enc("code enr_1\nrelay relay.lan:8443\nproxy https://relay.lan:8444\n")); c != 2 || !strings.Contains(errs, "never an argument") {
		t.Fatalf("a relay code on argv: %d %s", c, errs)
	}
}
