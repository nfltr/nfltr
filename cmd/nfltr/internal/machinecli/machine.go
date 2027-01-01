// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package machinecli is this machine's identity as a
// machine certificate (nfltr-relay's spec/MachineAuth.tla; the client side is
// github.com/nfltr/nfltr/relay/client/machinecert). `nfltr login --code-file/--oidc-token` makes
// the machine's key here, saves it readable by its owner only and sends the
// relay only a CSR with an enrolment code or a workload's OIDC token; the
// key is never printed, never on argv and never in the environment.
// Credential is what long-lived commands (nfltr http, nfltr up) present to
// the relay and renew.
package machinecli

import (
	"bufio"
	"cmp"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/relay/client/appenrol"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/machinecred"
	"github.com/nfltr/nfltr/relay/client/termtext"
)

func dir() string { return filepath.Dir(cliconfig.ConfigPath()) }

// KeyPath is the machine key's file.
func KeyPath() string { return machinecert.KeyPath(dir()) }

// CertPath is the machine certificate's file.
func CertPath() string { return machinecert.CertPath(dir()) }

func load() (*machinecert.Saved, error) { return machinecert.Load(dir()) }

// RelayBase is the HTTP base URL of the relay r names (its proxy URL, else
// the one its gRPC server implies).
func RelayBase(r cliconfig.Relay, getenv func(string) string) string {
	if r.ProxyURL != "" {
		return strings.TrimRight(r.ProxyURL, "/")
	}
	server := r.Server
	if server == "" {
		server = cliconfig.DefaultRelay()
	}
	return strings.TrimRight(cliutil.RelayHTTPBaseURL(server, true, getenv), "/")
}

const usage = `nfltr login — enrol this machine with a certificate

Usage:
  nfltr login --code-file <file|->
  nfltr login --oidc-token <file>

These make this machine's key here (` + machinecert.KeyFile + ` beside the config
file, readable by you only; it never leaves the machine and is never
printed) and send the relay a certificate request with a code from the
dashboard's Add machine or nfltr machines add (single use, 15 minutes;
read from <file>, or stdin with -; never on the command line). A
CI job or cloud VM sends its platform's OIDC token instead (--oidc-token,
read the same way, never printed): its audience is a workload rule's id
from the dashboard's Groups view, and the rule's name claim names the
machine. The certificate names the machine by its id; nfltr http, up
and cat present it to its relay and renew it
by themselves (it lasts 24 h; a machine that was off renews it when it
connects again, up to 90 days later). Only a revoked machine, or one off
for more than 90 days, signs in again: nfltr status says so.
`

// Enrol is `nfltr login --code-file|--oidc-token` (args are enrol's
// flags).
func Enrol(args []string) int {
	return run(append([]string{"enrol"}, args...), os.Getenv, os.Stdin, os.Stdout, os.Stderr)
}

// EnrolCode enrols this machine with the single-use code (nfltr config
// set-relay --code-file, after reading the file), asking the relay for
// name ("": the code's); cmd is the command the user ran ("login
// --relay"), which prefixes its errors.
func EnrolCode(cmd, code, name string, getenv func(string) string, stdout, stderr io.Writer) int {
	if name == "" || strings.TrimSpace(code) == "" {
		return enrol(cmd, []string{"--code", code}, getenv, nil, stdout, stderr)
	}
	key, err := machinecert.NewKey()
	if err != nil {
		return fail(stderr, cmd, err)
	}
	return enrolKey(cmd, key, strings.TrimSpace(code), "", []string{name}, getenv, stdout, stderr)
}

// HeldName is the relay machine name of the certificate this machine
// holds ("": none, or unreadable).
func HeldName() string {
	s, err := load()
	if err != nil {
		return ""
	}
	return s.Name
}

// HeldRelay is the relay host of the certificate this machine holds ("":
// none, or unreadable).
func HeldRelay() string {
	s, err := load()
	if err != nil {
		return ""
	}
	return s.RelayHost
}

// HoldsCertificate reports whether this machine holds a certificate.
func HoldsCertificate() bool {
	_, err := os.Stat(CertPath())
	return err == nil
}

func run(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(stdout, usage)
		return 0
	}
	switch args[0] {
	case "enrol", "enroll":
		return enrol("login", args[1:], getenv, stdin, stdout, stderr)
	case "status":
		return status(args[1:], stdout, stderr)
	}
	fmt.Fprint(stderr, usage)
	return 2
}

// cmd is the command the user ran ("login", "login --relay"),
// which prefixes every error.
func enrol(cmd string, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("nfltr "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	code := fs.String("code", "", "the enrolment `code` the dashboard's Add machine shows")
	codeFile := fs.String("code-file", "", "`file` holding the enrolment code (- reads stdin), to keep it off the command line")
	oidcFile := fs.String("oidc-token", "", "`file` holding this workload's OIDC token (- reads stdin)")
	if err := cliutil.ParseFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if err := enrolArgsErr(*code, *codeFile, *oidcFile, fs.Args()); err != nil {
		fmt.Fprintf(stderr, "nfltr %s: %v\n", cmd, err)
		return 2
	}
	var token string
	var err error
	if *codeFile != "" {
		*code, err = readToken("--code-file", *codeFile, stdin)
	}
	if err == nil && *oidcFile != "" {
		// The relay tells a JWT from other tokens by its shape.
		if token, err = readToken("--oidc-token", *oidcFile, stdin); err == nil && strings.Count(token, ".") != 2 {
			err = errors.New("--oidc-token: want one JWT in the file")
		}
	}
	if err != nil {
		return fail(stderr, cmd, err)
	}
	key, err := machinecert.NewKey()
	if err != nil {
		return fail(stderr, cmd, err)
	}
	return enrolKey(cmd, key, strings.TrimSpace(*code), token, []string{""}, getenv, stdout, stderr)
}

// EnrolSignIn enrols this machine by signing in at its relay's IdP: the key is made first and the ID token's nonce names it
// (appenrol.Nonce(K, K): no organisation key yet), so the token enrols
// this key only; the relay checks the token and admits its admin machine.
func EnrolSignIn(cmd, issuer, clientID, name string, open func(string) error, getenv func(string) string, stdout, stderr io.Writer) int {
	key, err := machinecert.NewKey()
	if err != nil {
		return fail(stderr, cmd, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	token, err := appenrol.SignIn(ctx, appenrol.SignInConfig{Issuer: issuer, ClientID: clientID, RelayKey: key.Public(), OrgKey: key.Public(), Open: open})
	if err != nil {
		return fail(stderr, cmd, fmt.Errorf("the sign-in at %s: %w (run it again)", issuer, err))
	}
	return enrolKey(cmd, key, "", token, []string{name}, getenv, stdout, stderr)
}

// nameTries is how many names EnrolCodeNumbered asks for.
const nameTries = 9

// EnrolCodeNumbered is EnrolCode for a machine that asks for a name nobody
// typed (its host name): when the relay's account, or its organisation,
// gave that name to a machine before, it asks for name-2, name-3, ... and
// a line says so. The relay spends no code on a name it refuses.
func EnrolCodeNumbered(cmd, code, name string, getenv func(string) string, stdout, stderr io.Writer) int {
	key, err := machinecert.NewKey()
	if err != nil {
		return fail(stderr, cmd, err)
	}
	names := []string{name}
	for n := 2; n <= nameTries; n++ {
		num := "-" + strconv.Itoa(n)
		names = append(names, strings.TrimRight(name[:min(len(name), 63-len(num))], "-")+num)
	}
	return enrolKey(cmd, key, strings.TrimSpace(code), "", names, getenv, stdout, stderr)
}

// enrolKey enrols key at the relay getenv names with a code, a token or
// an ID token, asking for the first of names ("": the code's) no machine
// had, and keeps the certificate.
func enrolKey(cmd string, key *ecdsa.PrivateKey, code, token string, names []string, getenv func(string) string, stdout, stderr io.Writer) int {
	r, _ := cliconfig.ResolveRelay(getenv)
	base := RelayBase(r, getenv)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c := &machinecert.Client{BaseURL: base, HTTP: machinecred.RenewHTTP()}
	name := names[0]
	cert, err := c.Enrol(ctx, code, token, name, key)
	for _, next := range names[1:] {
		if r, ok := errors.AsType[*machinecert.RefusedError](err); !ok || !strings.HasPrefix(strings.TrimSpace(r.Message), "name_taken: ") {
			break
		}
		fmt.Fprintf(stderr, "The name %s was given to a machine before; asking for %s.\n", name, next)
		name = next
		cert, err = c.Enrol(ctx, code, token, name, key)
	}
	if err != nil {
		_, answered := errors.AsType[*machinecert.RefusedError](err)
		err = enrolRefusal(cmd, cliutil.RelayUnreachable(err, base))
		if cmd == "join" && !answered {
			err = fmt.Errorf("%w. Then run nfltr join again with the same code", err)
		}
		return fail(stderr, cmd, err)
	}
	if err := keep(cert, key, getenv); err != nil {
		return fail(stderr, cmd, err)
	}
	fmt.Fprintf(stdout, "enrolled machine %s (%s)%s; certificate until %s\n", cert.MachineID, cert.Name, InGroup(cert.Group), cert.NotAfter.UTC().Format(time.RFC3339))
	if name != "" && cert.Name != name {
		fmt.Fprintf(stderr, "The relay named this machine %s, not %s: it does not take a name chosen at enrolment (an older nfltr-relay).\n", cert.Name, name)
	}
	return 0
}

// enrolRefusal is the relay's refusal of an enrolment as its sentence,
// without the client library's prefix and the error code before it
// ("machinecert: refused (403): enrol_refused: the enrolment code is
// unknown, used up or expired; ..."); any other error unchanged. For
// nfltr join, whose code nfltr machines add made, a refused code's next
// step is the user's command, not the one the relay names (its operator's
// nfltr-relay machines code, or the dashboard).
func enrolRefusal(cmd string, err error) error {
	r, ok := errors.AsType[*machinecert.RefusedError](err)
	if !ok {
		return err
	}
	msg := termtext.Long(strings.TrimSpace(r.Message))
	code, rest, found := strings.Cut(msg, ": ")
	if found && code != "" && strings.Trim(code, "abcdefghijklmnopqrstuvwxyz_") == "" {
		msg = rest
	}
	if code == "bad_name" || code == "name_taken" {
		what, _, _ := strings.Cut(msg, ";")
		return fmt.Errorf("the relay refused the name: %s; the code is not used: run nfltr %s again with --machine NAME (another name)", what, cmd)
	}
	if cmd == "join" && code == "enrol_refused" {
		what, _, _ := strings.Cut(msg, ";")
		return fmt.Errorf("the relay refused the enrolment: %s (a code enrols one machine, within 15 minutes): make a new one with nfltr machines add <name> on an admin's machine, then nfltr join --code-file - here with it; nothing was changed", what)
	}
	return fmt.Errorf("the relay refused the enrolment: %s", msg)
}

// InGroup is " in group g" for the enrolment lines, "" for no group (a
// relay of your own: "in group ;" read like a bug).
func InGroup(g string) string {
	if g == "" {
		return ""
	}
	return " in group " + g
}

// enrolArgsErr says why an enrolment's flags do not go together; nil
// when they do: one credential.
func enrolArgsErr(code, codeFile, oidcFile string, rest []string) error {
	given := 0
	for _, f := range []string{code, codeFile, oidcFile} {
		if f != "" {
			given++
		}
	}
	switch {
	case len(rest) > 0:
		return fmt.Errorf("unexpected argument %q: the code and OIDC token are read from files (--code-file, --oidc-token)", rest[0])
	case given != 1:
		return errors.New("give one of --code, --code-file or --oidc-token")
	}
	return nil
}

// keep saves cert and its key as this machine's certificate for the relay
// getenv names. It runs only once the relay answered: a refused enrolment
// leaves the machine as it was.
func keep(cert *machinecert.Cert, key *ecdsa.PrivateKey, getenv func(string) string) error {
	if err := os.MkdirAll(dir(), 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
		return err
	}
	prior, perr := load()
	good := perr == nil && !Lapsed(prior.NotAfter, time.Now())
	r, _ := cliconfig.ResolveRelay(getenv)
	s := &machinecert.Saved{Cert: *cert, RelayHost: machinecert.RelayHost(cmp.Or(r.Server, cliconfig.DefaultServer)), BaseURL: RelayBase(r, getenv)}
	if err := machinecert.SavePair(dir(), s, key); err != nil { // one pair: a login killed at any step leaves one (relay spec/pair)
		return err
	}
	if err := saveHost(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	Forget()
	trace("enrol", good, verdictFacts{})
	return nil
}

// Login is a browser sign-in's machine key and CSR: `nfltr login`
// sends CSR to the relay's /cli-signup, which answers with the certificate.
type Login struct {
	key *ecdsa.PrivateKey
	CSR []byte // DER
}

// NewLogin makes a fresh machine key and its CSR; nothing is saved.
func NewLogin() (*Login, error) {
	key, err := machinecert.NewKey()
	if err != nil {
		return nil, err
	}
	csr, err := machinecert.CSR(key)
	if err != nil {
		return nil, err
	}
	return &Login{key: key, CSR: csr}, nil
}

// Save keeps the chain the relay answered with (PEM, the certificate then
// the CA's) as this machine's certificate, as nfltr login --code-file does. A
// chain for another key is refused.
func (l *Login) Save(chain, machineID, name, group string) (*machinecert.Cert, error) {
	c, err := machinecert.ParseCert([]byte(chain))
	if err != nil {
		return nil, err
	}
	if pub, ok := c.Leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&l.key.PublicKey) {
		return nil, errors.New("the relay's certificate is not for this login's key")
	}
	c.MachineID, c.Name, c.Group = machineID, name, group
	return c, keep(c, l.key, os.Getenv)
}

func readToken(flagName, file string, stdin io.Reader) (string, error) {
	if file == "" {
		return "", nil
	}
	var b []byte
	var err error
	if file == "-" {
		b, err = io.ReadAll(io.LimitReader(bufio.NewReader(stdin), 16<<10)) // an OIDC token is up to 16 KiB
	} else {
		b, err = os.ReadFile(file) // #nosec G304 -- the operator names the token file
	}
	if err != nil {
		return "", err
	}
	t := strings.TrimSpace(string(b))
	if t == "" || strings.ContainsAny(t, " \t\r\n") {
		return "", errors.New(flagName + ": want one token in the file")
	}
	return t, nil
}

func status(args []string, stdout, stderr io.Writer) int {
	asJSON := len(args) == 1 && args[0] == "--json"
	if len(args) > 0 && !asJSON {
		fmt.Fprint(stderr, usage)
		return 2
	}
	s, err := load()
	if errors.Is(err, os.ErrNotExist) {
		return fail(stderr, "status", errors.New("this machine holds no certificate: nfltr login"))
	}
	if err != nil {
		return fail(stderr, "status", err)
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"machine_id": s.MachineID, "name": s.Name, "group": s.Group, "not_after": s.NotAfter, "relay": s.RelayHost})
		return 0
	}
	state := ExpiryState(s.NotAfter, time.Now())
	fmt.Fprintf(stdout, "machine    %s\nname       %s\ngroup      %s\nrelay      %s\nnot_after  %s (%s)\n",
		s.MachineID, s.Name, s.Group, s.RelayHost, s.NotAfter.UTC().Format(time.RFC3339), state)
	return 0
}

func fail(w io.Writer, what string, err error) int {
	fmt.Fprintf(w, "nfltr %s: %v\n", what, err)
	return 1
}
