// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"bytes"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
)

// TestCatTarget: cat takes one target naming a service; the deleted
// <agent> <port> form and a bare agent are usage errors
// before any relay is dialled.
func TestCatTarget(t *testing.T) {
	//serial: sets the process environment (t.Setenv), which the command reads
	machinetest.EnrolledGuard(t)
	ev := &Events{W: io.Discard, Format: FormatJSON}
	for _, tc := range []struct {
		args []string
		ok   bool
	}{
		{[]string{"home/db"}, true},
		{[]string{"db/pg"}, true},
		{[]string{"web-1.db/pg"}, false},
		{[]string{"pg@db"}, false},
		{nil, false},
		{[]string{"home"}, false},
		{[]string{"home", "22"}, false},
		{[]string{"home/db", "extra"}, false},
	} {
		if _, code := parsePipe(append([]string{"--plain"}, tc.args...), ev); (code < 0) != tc.ok {
			t.Errorf("parsePipe(%q) = %d, want ok=%v", tc.args, code, tc.ok)
		}
	}
}

// TestForwardUsageErrors: forward refuses a bad target or listen
// endpoint with the usage exit code, before any relay is dialled.
func TestForwardUsageErrors(t *testing.T) {
	t.Parallel()
	want := int(nfnet.CodeUsage)
	for _, args := range [][]string{
		{"--listen", "127.0.0.1:0"},
		{"--listen", "127.0.0.1:0", "home", "22"},
		{"home/db"},
		{"--listen", "unix:", "home/db"},
		{"--log-format", "xml", "--listen", "127.0.0.1:0", "home/db"},
	} {
		if code := ForwardCmd(args); code != want {
			t.Errorf("ForwardCmd(%q) = %d, want %d", args, code, want)
		}
	}
}

// TestNF1Target: a capability address is a target of its own (no / or
// @), parsed offline: a typo is a usage error (exit 1), and so is a
// --server that names another relay than the address's, or --plain (an
// address is always end to end). No account is needed for it.
func TestNF1Target(t *testing.T) {
	//serial: sets the process environment (t.Setenv), which the command reads
	l, _, err := nf1.Mint("relay.test:8443")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Address().String()
	af := addressFile(t, addr)
	ev := &Events{W: io.Discard, Format: FormatJSON}
	o, code := parsePipe([]string{"--server", "relay.test:8443", "--address-file", af}, ev)
	if code >= 0 || !o.Target.IsAddress() || o.Target.Fixed.Address != l.Address() || o.Config.ClientCert != nil || !o.E2EE {
		t.Fatalf("parsePipe(nf1): code %d, %+v", code, o)
	}
	if strings.Contains(o.target(), addr[10:]) {
		t.Fatalf("the target in events shows the address: %q", o.target())
	}
	// The hosted default names no relay of the user's choosing: the
	// address's relay is used.
	t.Setenv("NFLTR_SERVER", "")
	if _, code := parsePipe([]string{"--address-file", af}, ev); code >= 0 {
		t.Fatalf("default --server: exit %d", code)
	}
	want := int(nfnet.CodeUsage)
	for _, args := range [][]string{
		{"--address-file", addressFile(t, typo(addr))},
		{"--server", "other.test:8443", "--address-file", af},
		{"--plain", "--address-file", af},
	} {
		if _, code := parsePipe(args, ev); code != want {
			t.Errorf("parsePipe(%q) = %d, want %d", args[:len(args)-1], code, want)
		}
	}
}

// addressFile is a 0600 file holding addr.
func addressFile(t *testing.T, addr string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "address")
	if err := os.WriteFile(p, []byte(addr+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestNF1TypoNeverReachesTheRelay: an address typed into another form
// (nf1.../db, db@nf1..., web.nf1.../db) is a usage error, and its text is in
// no event: before the SDK's parser such a text went to the relay as an
// agent's name (nfnet.ParseTarget).
func TestNF1TypoNeverReachesTheRelay(t *testing.T) {
	//serial: sets the process environment (t.Setenv), which the command reads
	machinetest.Enrolled(t, "relay.test")
	l, _, err := nf1.Mint("relay.test:8443")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Address().String()
	for _, target := range []string{addr + "/db", "db@" + addr, "web." + addr + "/db", strings.ToUpper(addr) + "/db"} {
		var out bytes.Buffer
		if _, code := parsePipe([]string{"--plain", target}, &Events{W: &out, Format: FormatJSON}); code != int(nfnet.CodeUsage) {
			t.Errorf("parsePipe(<address in another form>) = %d, want %d", code, int(nfnet.CodeUsage))
		}
		if strings.Contains(strings.ToLower(out.String()), strings.ToLower(addr[3:])) {
			t.Errorf("the usage error shows the address's text")
		}
	}
}

// typo changes the address's last character.
func typo(addr string) string {
	last := "a"
	if strings.HasSuffix(addr, last) {
		last = "b"
	}
	return addr[:len(addr)-1] + last
}

// TestNF1AddressNeverOnArgv: an nf1 address is a secret, and a command
// line is readable by every user of the machine (ps, /proc/<pid>/cmdline):
// every verb that opens one refuses it there (exit 1, the error names
// --address-file and never the address) and takes it from a file only
// its owner can read, or from stdin with - (not pipe's: its stdin is
// the session).
func TestNF1AddressNeverOnArgv(t *testing.T) {
	t.Parallel()
	l, _, err := nf1.Mint("relay.test:8443")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Address().String()
	usage := int(nfnet.CodeUsage)
	var out bytes.Buffer
	if _, code := parsePipe([]string{"--server", "relay.test:8443", addr}, &Events{W: &out, Format: FormatJSON}); code != usage ||
		!strings.Contains(out.String(), "--address-file") || strings.Contains(out.String(), addr[3:]) {
		t.Fatalf("pipe <address on argv>: exit %d, %s; want %d naming --address-file, never the address", code, out.String(), usage)
	}
	src := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, run := range map[string]func([]string) int{
		"forward": func(a []string) int { return ForwardCmd(append([]string{"--listen", "127.0.0.1:0"}, a...)) },
		"cp":      func(a []string) int { return CpCmd(append([]string{src}, a...)) },
		"perf":    PerfCmd,
	} {
		if code := run([]string{"--server", "relay.test:8443", addr}); code != usage {
			t.Errorf("cat %s <address on argv>: exit %d, want %d", name, code, usage)
		}
	}

	dir := t.TempDir()
	file := func(name string, mode os.FileMode, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ev := &Events{W: io.Discard, Format: FormatJSON}
	o, code := parsePipe([]string{"--server", "relay.test:8443", "--address-file", file("ok", 0o600, addr+"\n")}, ev)
	if code >= 0 || !o.Target.IsAddress() || o.Target.Fixed.Address != l.Address() || !o.E2EE {
		t.Fatalf("parsePipe(--address-file): code %d, %+v", code, o)
	}
	for name, args := range map[string][]string{
		"a file others can read": {"--address-file", file("open", 0o644, addr)},
		"a file and a target":    {"--address-file", file("ok2", 0o600, addr), "home/db"},
		"not an address":         {"--address-file", file("agent", 0o600, "home/db")},
		"pipe's stdin":           {"--address-file", "-"},
	} {
		var out bytes.Buffer
		if _, code := parsePipe(append([]string{"--server", "relay.test:8443"}, args...), &Events{W: &out, Format: FormatJSON}); code != usage || strings.Contains(out.String(), addr[3:]) {
			t.Errorf("parsePipe(%s): exit %d, %s; want %d, never the address", name, code, out.String(), usage)
		}
	}
	// stdin (forward, cp, perf): the address is read until EOF.
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	sf := addSessionFlags(fs)
	sf.stdin = strings.NewReader(addr + "\n")
	if err := fs.Parse([]string{"--server", "relay.test:8443", "--address-file", "-"}); err != nil {
		t.Fatal(err)
	}
	if o, code := sf.options(nil, ev); code >= 0 || o.Target.Fixed.Address != l.Address() {
		t.Fatalf("--address-file - from stdin: code %d, %+v", code, o)
	}
}

// TestNF1OpenTimeout: an nf1 dial with direct paths (the default) and no
// --open-timeout waits past the SDK's 55 s direct-path bound of an address
// served with no account (exit 12 there, never the 10 s default's exit 5);
// a given --open-timeout, or --direct=off, keeps the flag's value.
func TestNF1OpenTimeout(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "1m0s"},
		{[]string{"--direct"}, "1m0s"},
		{[]string{"--direct", "--open-timeout", "5s"}, "5s"},
		{[]string{"--direct", "--open-timeout", "90s"}, "1m30s"},
		{[]string{"--direct", "--open-timeout", "10s"}, "10s"},
		{[]string{"--direct=off"}, "10s"},
	} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		sf := addSessionFlags(fs)
		if err := fs.Parse(tc.args); err != nil {
			t.Fatal(err)
		}
		o := nfnet.DialOptions{Direct: transportcli.AddressDirect(sf.directSet, sf.direct)}
		if got := sf.nf1OpenTimeout(nfnet.Target{Kind: nfnet.AddressTarget}, o).String(); got != tc.want {
			t.Errorf("%v: open timeout %s, want %s", tc.args, got, tc.want)
		}
	}
}
