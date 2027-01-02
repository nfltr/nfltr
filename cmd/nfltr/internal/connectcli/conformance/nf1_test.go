// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/machinecred"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestNF1Address: nfltr serve --address and pipe / forward nf1...
// through a private relay serving capability addresses: the address is printed
// once and kept in an owner-only file, never on argv; a client with no API
// key gets the service's bytes both ways with a half close; a forged
// secret under the right key is refused by the service (exit 10), a
// tampered address by its pin (exit 7), the relay's per-address cap is
// exit 4, an address holder's declaration of the address under its own
// account is refused at its start (R6), and a replaced address no longer
// opens (exit 3).
func TestNF1Address(t *testing.T) {
	t.Parallel() // its own relay, agent and ports
	// The per-source caps are lifted: every client here is 127.0.0.1 (at
	// the defaults the burst refuses this test's later opens with exit 4).
	r := startNF1Relay(t, "NF1_ADDRESS_MAX=1", "NF1_SOURCE_BURST=100", "NF1_OPEN_BURST=100")
	svc := upperService(t)
	cfgDir := t.TempDir()
	cfg := filepath.Join(cfgDir, "nfltr.json")
	serve := func(extra ...string) (*proc, string) {
		t.Helper()
		cmd := r.nfltr(append([]string{"serve", "up", "--agent", "nfa", "--address", "--forward", "127.0.0.1:" + strconv.Itoa(svc.port()),
			"--server", "127.0.0.1:" + strconv.Itoa(r.port)}, extra...)...)
		cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr(), r.own(t, cfg))
		p := startProc(t, "serve", cmd)
		p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "nfa/up") && strings.Contains(out, "SERVICE") })
		return p, printedAddress(p.output())
	}
	p, addr := serve()
	if addr == "" {
		t.Fatalf("no address printed\n%s", p.output())
	}
	keyFile := filepath.Join(cfgDir, "nf1", "nfa.up.key")
	if fi, err := os.Stat(keyFile); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("address file %s: %v %v, want mode 0600", keyFile, fi, err)
	}
	noAddressOnArgv(t, p, addr)
	show := r.nfltr("serve", "up", "--agent", "nfa", "--show-address")
	show.Env = append(show.Env, "NFLTR_CONFIG="+cfg)
	if out, err := show.Output(); err != nil || strings.TrimSpace(string(out)) != addr {
		t.Fatalf("--show-address: %v, not the printed address", err)
	}

	// A client of no account: no API key, no saved config.
	anon := func(args ...string) *exec.Cmd {
		cmd := exec.Command(r.bin, viaFile(t, args)...)
		for _, kv := range r.env("NFLTR_CONFIG=" + filepath.Join(t.TempDir(), "none.json")) {
			if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
				cmd.Env = append(cmd.Env, kv)
			}
		}
		return cmd
	}
	pipe := func(target string, in io.Reader, exit int, code string, args ...string) string {
		t.Helper()
		cmd := anon(append([]string{"pipe", "--server", r.httpAddr()}, append(args, target)...)...)
		cmd.Stdin = in
		var out bytes.Buffer
		cmd.Stdout = &out
		p := startProc(t, "pipe", cmd)
		if got := p.exitCode(t, 30*time.Second); got != exit {
			t.Fatalf("pipe: exit %d, want %d\n%s", got, exit, p.output())
		}
		if exit != 0 {
			if errs := p.events("error"); len(errs) != 1 || errs[0].Code != code {
				t.Fatalf("pipe: error events %+v, want code %s", errs, code)
			}
		} else if opens := p.events("open"); len(opens) != 1 || opens[0].E2EE == nil || !*opens[0].E2EE {
			t.Fatalf("pipe: open events %+v, want one end to end", opens)
		}
		if strings.Contains(p.output(), addr) {
			t.Fatal("the pipe's events show the address")
		}
		return out.String()
	}
	// On argv the address is refused before anything is dialled: a
	// command line is readable by every user of the machine.
	onArgv := exec.Command(r.bin, "pipe", "--server", r.httpAddr(), addr)
	onArgv.Env = anon().Env
	if out, err := onArgv.CombinedOutput(); exitCode(err) != 1 || !bytes.Contains(out, []byte("--address-file")) || bytes.Contains(out, []byte(addr)) {
		t.Fatalf("pipe <address on argv>: %v, want exit 1 naming --address-file, never the address", err)
	}
	if got := pipe(addr, strings.NewReader("hello"), 0, ""); got != "HELLO:5" {
		t.Fatalf("pipe: %q, want HELLO:5 (the service answers after the half close)", got)
	}

	// forward: a local endpoint, one session per connection.
	fwd := startProc(t, "forward", anon("forward", "--server", r.httpAddr(), "--log-format", "json", "--listen", "127.0.0.1:0", addr))
	fwd.waitFor(t, 30*time.Second, func(string) bool { return len(fwd.events("listening")) == 1 })
	fport := fwd.boundPort(t, "forward")
	noAddressOnArgv(t, fwd, addr)
	c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(fport))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("abc"))
	_ = c.(*net.TCPConn).CloseWrite()
	if b, _ := io.ReadAll(c); string(b) != "ABC:3" {
		t.Fatalf("forward: %q\n%s", b, fwd.output())
	}
	_ = c.Close()
	fwd.kill()

	a, err := capaddr.Parse(addr)
	if err != nil {
		t.Fatal(err)
	}
	// Another secret under the service's own key and rid (only its owner
	// can make one: the key is in the owner-only file): the service
	// refuses the proof before one byte of the service.
	pipe(forge(t, keyFile, a), strings.NewReader("x"), 10, "e2ee_client_refused")
	// A tampered secret no longer matches the pin: the server is not this
	// address's.
	tampered := a
	tampered.Secret[0] ^= 1
	pipe(tampered.String(), strings.NewReader("x"), 7, "e2ee_pin_mismatch")

	// The per-address cap (1 here): a second session while one is open.
	held, hold := io.Pipe()
	first := anon("pipe", "--server", r.httpAddr(), addr)
	first.Stdin = held
	fp := startProc(t, "held pipe", first)
	fp.waitFor(t, 30*time.Second, func(string) bool { return len(fp.events("open")) == 1 })
	noAddressOnArgv(t, fp, addr)
	pipe(addr, strings.NewReader("x"), 4, "refused")
	_ = hold.Close()
	if code := fp.exitCode(t, 30*time.Second); code != 0 {
		t.Fatalf("held pipe: exit %d\n%s", code, fp.output())
	}

	// R6: an address holder
	// declares its rid under an account of its own, with no registration
	// proof or with its own key's: refused at its start; the owner's address
	// still served.
	holderCfg := filepath.Join(t.TempDir(), "config.yaml")
	r.enrol(t, holderCfg, "holder", "")
	holder := machinecred.ForRelay(filepath.Dir(holderCfg), "127.0.0.1:"+strconv.Itoa(r.port))
	if holder == nil {
		t.Fatal("machine holder enrolled with no certificate")
	}
	own, _, err := nf1.Mint(r.httpAddr())
	if err != nil {
		t.Fatal(err)
	}
	decl := agentservices.Format([]agentservices.Decl{{Name: "up", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, NF1: a.RID}})
	for name, reg := range map[string][]byte{"no proof": nil, "its own key's proof": own.RegistrationProof()} {
		md := []string{agentservices.Header, decl}
		if reg != nil {
			md = append(md, agentservices.RegHeader, agentservices.FormatReg(a.RID, reg))
		}
		h := agent.New(agent.Config{ServerAddr: "127.0.0.1:" + strconv.Itoa(r.port), AgentID: "holder",
			TLSConfig: holder.TLSConfig(relaytrust.WithPin(&tls.Config{MinVersion: tls.VersionTLS12}, r.pin)), Logger: slog.New(slog.DiscardHandler)}, agent.WithMetadata(md...))
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		err := h.Connect(ctx)
		cancel()
		h.Close()
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("an address holder's declaration, %s: %v, want InvalidArgument", name, err)
		}
	}
	if got := pipe(addr, strings.NewReader("still"), 0, ""); got != "STILL:5" {
		t.Fatalf("the owner's address after a holder's declaration: %q", got)
	}

	// A new address revokes the old one.
	p.kill()
	_, renewed := serve("--new-address")
	if renewed == "" || renewed == addr {
		t.Fatal("--new-address printed no new address")
	}
	// An address no service holds is not_found at once, not held for the
	// open bound (60 s by default with direct paths): the
	// relay's answer for an address is final.
	t0 := stalltest.Start(t)
	pipe(addr, strings.NewReader("x"), 3, "not_found")
	if took := t0.Ran(); took > 2*time.Second {
		t.Fatalf("an unknown address took %v to not_found, want under 2 s", took)
	}
	if got := pipe(renewed, strings.NewReader("again"), 0, ""); got != "AGAIN:5" {
		t.Fatalf("pipe to the new address: %q", got)
	}
}

// printedAddress is the address serve printed once (the line after
// "Address of"), "" for none.
func printedAddress(out string) string {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "Address of ") && sc.Scan() {
			return strings.TrimSpace(sc.Text())
		}
	}
	return ""
}

// forge is a's rid under another secret, pinned to the service's own key
// (read from its address file).
func forge(t *testing.T, keyFile string, a capaddr.Address) string {
	t.Helper()
	b, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := base64.StdEncoding.DecodeString(string(bytes.Fields(b)[1]))
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(ed25519.NewKeyFromSeed(seed).Public())
	if err != nil {
		t.Fatal(err)
	}
	f := a
	_, _ = rand.Read(f.Secret[:])
	f.Pin = capaddr.Pin(f.Secret, spki)
	return f.String()
}

// noAddressOnArgv fails when p's command line, which every user of the
// machine reads (ps, /proc/<pid>/cmdline), holds addr.
func noAddressOnArgv(t *testing.T, p *proc, addr string) {
	t.Helper()
	out, err := exec.Command("ps", "-ww", "-o", "args=", "-p", strconv.Itoa(p.cmd.Process.Pid)).Output()
	if err != nil {
		t.Fatalf("ps %s: %v", p.name, err)
	}
	if bytes.Contains(out, []byte(addr)) {
		t.Fatalf("%s: its command line (ps, /proc/<pid>/cmdline) holds the nf1 address", p.name)
	}
}

// viaFile is args with each nf1 address replaced by --address-file and an
// owner-only file holding it: the way a client takes an address, never on
// its argv.
func viaFile(t *testing.T, args []string) []string {
	t.Helper()
	out := make([]string, 0, len(args)+1)
	for _, a := range args {
		if _, err := capaddr.Parse(a); err == nil {
			out = append(out, "--address-file", writeFile(t, t.TempDir(), "address", a+"\n"))
			continue
		}
		out = append(out, a)
	}
	return out
}

// exitCode is err's process exit code (0 for nil, -1 when it did not exit).
func exitCode(err error) int {
	if ee, ok := errors.AsType[*exec.ExitError](err); ok {
		return ee.ExitCode()
	}
	if err != nil {
		return -1
	}
	return 0
}
