// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/identity"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/signedout"
)

// loginOpenBrowser opens a URL in the default browser; tests replace it.
var loginOpenBrowser = cliutil.OpenBrowser

// loginSignupURL is the CLI sign-up endpoint that signs this machine's
// certificate request after Google sign-in; tests replace it.
var loginSignupURL = "https://nfltr.xyz/cli-signup"

// loginSuccessPage is the callback's reply page. It stays above browserLogin:
// semgrep sees a constant only below its declaration.
const loginSuccessPage = `<!doctype html>
<html><head><meta charset="utf-8"><title>nfltr · signed in</title>
<style>body{font-family:system-ui,sans-serif;max-width:34rem;margin:8rem auto;padding:0 1rem;line-height:1.5;color:#222}h1{font-size:1.4rem}code{background:#f4f4f4;padding:0.1rem 0.3rem;border-radius:3px}</style></head>
<body>
<h1>✓ Signed in to nfltr</h1>
<p>This machine is signed in and stays signed in by itself. You can close this tab and return to your terminal.</p>
</body></html>`

// configLogin implements `nfltr login`: a browser sign-in at the
// relay's /cli-signup with this machine's certificate request; the relay
// returns the signed chain to a loopback callback and it is saved beside the
// key made here (key file 0600).
func configLogin(args []string) int {
	fs := flag.NewFlagSet("nfltr login", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "for a program: each step of the browser sign-in as a JSON object a line on stdout, until stdin ends; makes no organisation (nfltr org init --json does)")
	noBrowser := fs.Bool("no-browser", false, "print the sign-in URL instead of opening a browser (headless or remote shells)")
	timeout := fs.Duration("timeout", 10*time.Minute, "how long to wait for the browser sign-in")
	machine := fs.String("machine", "", "this machine's name in the account (lower-case letters, digits, '-'; default: one the relay makes, renamed with nfltr machines rename; with --relay and a relay's --code-file: asked at a terminal, the host name offered, else the code's); dial its services as <machine>/<service>")
	codeFile := fs.String("code-file", "", "enrol this machine instead, with the enrolment code the dashboard's Add machine shows, from `file` (- reads stdin; never the command line, which other users of this machine can read)")
	oidcFile := fs.String("oidc-token", "", "enrol this machine (a CI job, a cloud VM) with its OIDC token from `file` (- reads stdin)")
	replace := fs.Bool("replace", false, "enrol although this machine holds a good certificate: a new machine replaces it here (revoke the old one with nfltr machines revoke)")
	relay := fs.String("relay", "", "use your own relay (beta): its gRPC `host:port`, with --proxy-url and, for a self-signed certificate, --cert-sha256; with --code-file this machine enrols there; hosted goes back to nfltr.xyz")
	proxyURL := fs.String("proxy-url", "", "with --relay: the relay's HTTPS `url` (nfltr relay serve prints it)")
	joinFile := fs.String("join", "", "sign in and join the organisation of the code (nfltr machines add) or invite you were sent, from `file` (- reads stdin): this login makes no organisation of one; an invite naming a relay you run without a code takes that relay's code with --code-file")
	noOrg := fs.Bool("no-org", false, "make no organisation on this machine's first login (CI, automation; nfltr org init makes one later)")
	pin := fs.String("cert-sha256", "", "with --relay: SHA-256 `fingerprint` of the relay's self-signed certificate (nfltr relay serve prints it); omit for a CA-issued certificate")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: nfltr login [flags]

Signs in with Google in your browser and enrols this machine in your
account: its key is made here and never leaves the machine, the relay
signs its certificate request and the certificate comes back to a
callback on 127.0.0.1 only (saved beside %s, key file 0600).

--code-file or --oidc-token enrol without a browser: the relay gets the
certificate request with the code (dashboard: Add machine, or nfltr
machines add) or the workload's OIDC token; files are read, never the
command line. A --code-file from nfltr machines
add on a machine of your organisation is an enrolment bundle: the
login then also joins this machine to the organisation.

At a terminal, a machine's first login also makes your organisation of
one when your account has none: this machine is its root (nfltr org init:
a passphrase for the root key, two recovery keys in ~/nfltr-recovery to
move offline, this machine joined, nfltr as its service). An
account that has one is told to join it (nfltr join). --no-org, no
terminal, or --oidc-token make none and print how to make it later. The
exit status is 0 once signed in, 1 if making the organisation failed
(the machine stays signed in).

--relay host:port points every nfltr command at your own relay (beta)
unless NFLTR_SERVER or NFLTR_PROXY_URL names another: it saves the gRPC
address, --proxy-url and, for a self-signed certificate, --cert-sha256;
with --code-file (a code from nfltr-relay machines code) the machine
enrols there first and the relay is saved only once it did. --relay
hosted forgets the saved relay: back to nfltr.xyz.

--no-browser prints the URL instead of opening it; the browser must run
on this machine. On a headless machine, take a code from the dashboard's
Add machine and run 'nfltr login --code-file -'.

Flags:
`, cliconfig.ConfigPath())
		fs.SetOutput(os.Stderr)
		fs.PrintDefaults()
	}
	for _, a := range args {
		if a == "--token" || a == "-token" || strings.HasPrefix(a, "--token=") || strings.HasPrefix(a, "-token=") {
			fmt.Fprintln(os.Stderr, "nfltr login: --token (a group enrolment token) was removed: enrol each machine with a single-use code, `nfltr machines add <name> --group <group>` on an admin's machine, then `nfltr login --code-file -` here.")
			return 2
		}
	}
	if err := cliutil.ParseFlags(fs, cliutil.ReorderArgs(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "Error: nfltr login takes no arguments (%q); Run 'nfltr login --help' for usage.\n", fs.Arg(0))
		return 2
	}
	kept, err := signedout.Read(cfgDir())
	if err == nil && kept != nil && *joinFile != "" {
		err = signedout.Refuse(cfgDir())
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	if kept != nil && *machine == "" && *codeFile == "" && *oidcFile == "" {
		*machine = kept.Machine // the name its organisation knows this computer by
	}
	if *asJSON {
		for _, f := range []string{"code-file", "oidc-token", "replace", "relay", "join"} {
			if v := fs.Lookup(f).Value.String(); v != "" && v != "false" {
				fmt.Fprintf(os.Stderr, "Error: --json is the browser sign-in at nfltr.xyz: run it without --%s; nothing was changed\n", f)
				return 2
			}
		}
		return loginJSON(*machine, *noBrowser, *timeout, os.Stdin, os.Stdout, os.Stderr)
	}
	var join []byte
	if *joinFile != "" {
		if *relay != "" || *oidcFile != "" {
			fmt.Fprintln(os.Stderr, "Error: --join takes the relay and the enrolment from the code or invite: run nfltr login --join FILE|- alone")
			return 2
		}
		if *joinFile == "-" && *codeFile == "-" {
			fmt.Fprintln(os.Stderr, "Error: --join and --code-file both read stdin: name the invite's file (nfltr login --join INVITE --code-file -); nothing was changed")
			return 2
		}
		var err error
		if join, err = readJoinFile(*joinFile, os.Stdin); err != nil {
			fmt.Fprintf(os.Stderr, "Error: --join: %v\n", err)
			return 1
		}
		if *machine != "" && !identity.ValidMachineName(*machine) {
			fmt.Fprintf(os.Stderr, "Error: --machine %q: a machine name is 1-63 lower-case letters, digits and '-', not starting or ending with '-'; nothing was changed\n", *machine)
			return 2
		}
		if *codeFile != "" {
			return loginJoinCode(join, *joinFile, *codeFile, *machine)
		}
		// A wrong line or half an invite: refused here, or this machine
		// would sign in at nfltr.xyz first, whatever relay was meant.
		if err := orgcli.CheckJoinText(join); err != nil {
			fmt.Fprintf(os.Stderr, "Error: --join: %v; then run nfltr login --join %s again; nothing was changed\n", err, inviteFileName(*joinFile))
			return 1
		}
		if m, err := orgcli.ParseMachineCode(join); err == nil {
			if err := nameJoins(m, *machine, "nfltr login --join "+*joinFile); err != nil {
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				return 1
			}
		}
		// A code or invite that enrols by itself, or a machine signed
		// in already: no sign-in, the join alone. One the relay accepts no
		// more (revoked) signs in again.
		signedIn := machinecli.HoldsCertificate()
		if signedIn && !orgcli.EnrolsByItself(join) {
			_, err := loginAccountOrg()
			if relayRefuses(err) {
				signedIn, *replace = false, true
			}
		}
		if orgcli.EnrolsByItself(join) || signedIn {
			return orgcli.JoinText(join, *machine, JoinMachineCode, EnrolRelayCode)
		}
		// An invite naming a relay you run without a code: the browser
		// sign-in is nfltr.xyz's, the wrong relay.
		if r, ok := orgcli.InviteRelay(join); ok && r.Code == "" {
			fmt.Fprintf(os.Stderr, "Error: the invite is for relay %s, which enrols this machine by a relay code from its operator (nfltr-relay machines code --name NAME): run nfltr login --join %s --code-file CODE; nothing was changed\n", r.Relay, inviteFileName(*joinFile))
			return 1
		}
		// So is a relay of your own for an organisation's code.
		if m, err := orgcli.ParseMachineCode(join); err == nil {
			if relay := ownRelay(m); relay != "" {
				fmt.Fprintf(os.Stderr, "Error: %v\n", needsRelayCode(relay, cmp.Or(*machine, orgcli.JoinName(m.Join))))
				return 1
			}
		}
	}
	if kept != nil && machinecli.HoldsCertificate() && !*replace && (*relay == "" || machinecli.ForRelay(*relay) != nil) {
		rc, done := goesOn(kept)
		if done {
			return rc
		}
		*replace = true
	}
	// The first enrolment of this machine makes its organisation of one
	// (offerOrg) at a terminal, unless --no-org or a workload's
	// --oidc-token; a login that joined one (an enrolment bundle) is in one.
	first := !machinecli.HoldsCertificate()
	if *relay != "" {
		if *machine != "" && (*codeFile == "" || !identity.ValidMachineName(*machine)) {
			fmt.Fprintf(os.Stderr, "Error: --machine %q with --relay: a name for the machine a relay's --code-file enrols, 1-63 lower-case letters, digits and '-', not starting or ending with '-'; nothing was changed\n", *machine)
			return 2
		}
		rc := loginRelay(*relay, *proxyURL, *pin, *codeFile, *machine, *replace)
		if rc != 0 || *codeFile == "" || !first || kept != nil {
			return linked(rc)
		}
		return offerOrg(loginInteractive() && !*noOrg, os.Stderr) // a relay of your own: its first login as nfltr.xyz's
	}
	offer := func(rc int) int {
		if rc == 0 && join != nil { // nfltr login --join: signed in, now the join; no organisation of one
			return orgcli.JoinText(join, *machine, JoinMachineCode, EnrolRelayCode)
		}
		if rc != 0 || !first || kept != nil {
			return linked(rc)
		}
		return offerOrg(loginInteractive() && !*noOrg && *oidcFile == "", os.Stderr)
	}
	if (*codeFile != "" || *oidcFile != "") && *machine != "" {
		fmt.Fprintln(os.Stderr, "Error: --machine names a machine that signs in in the browser: a code or an OIDC token carries its machine's name already (rename it with nfltr machines rename)")
		return 2
	}
	if *codeFile != "" && *oidcFile == "" {
		return offer(enrolCodeFile(*codeFile, os.Stdin, os.Stdout, os.Stderr, func(c, _ string, _ []byte) int {
			if rc := refusedOverGood(*replace); rc != 0 {
				return rc
			}
			return machinecli.Enrol([]string{"--code", c})
		}))
	}
	if *codeFile != "" || *oidcFile != "" {
		var args []string
		for _, f := range [][2]string{{"--code-file", *codeFile}, {"--oidc-token", *oidcFile}} {
			if f[1] != "" {
				args = append(args, f[0], f[1])
			}
		}
		if rc := refusedOverGood(*replace); rc != 0 {
			return rc
		}
		return offer(machinecli.Enrol(args))
	}
	if *machine != "" && !identity.ValidMachineName(*machine) {
		fmt.Fprintf(os.Stderr, "Error: --machine %q: a machine name is 1-63 lower-case letters, digits and '-', starting with a letter or digit\n", *machine)
		return 2
	}
	if rc := refusedOverGood(*replace); rc != 0 {
		return rc
	}
	open := loginOpenBrowser
	if *noBrowser {
		open = nil
	}
	login, err := machinecli.NewLogin()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: login failed: %v\n", err)
		return 1
	}
	res, err := browserLogin(loginSignupURL, *machine, login.CSR, *timeout, open, os.Stderr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: login failed: %v\n", err)
		return 1
	}
	cert, err := login.Save(res.chain, res.machineID, res.name, res.group)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error saving the machine certificate: %v\n", err)
		return 1
	}
	fmt.Printf("machine %s (%s)%s is signed in; it stays signed in by itself (%s)\n", cert.MachineID, cert.Name, machinecli.InGroup(cert.Group), machinecli.CertPath())
	return offer(0)
}

// linkEnrolled is orgcli's (a test's stand-in).
var linkEnrolled = orgcli.LinkEnrolled

// linked links the enrolment a login just made (rc 0) to the person of the
// organisation this machine is in, if any, and returns rc: 1 when the
// relay ended the enrolment for it (the organisation removed the person
// whose certificate this machine still holds).
func linked(rc int) int {
	if rc = resumed(rc); rc == 0 {
		if err := linkEnrolled(os.Stdout, os.Stderr); err != nil {
			fmt.Fprintf(os.Stderr, "nfltr login: %v\n", err)
			return 1
		}
	}
	return rc
}

// loginResult is what the relay's callback carried: the machine's id, its
// certificate chain (PEM), name and group.
type loginResult struct {
	machineID, chain, name, group string
	err                           error
}

// browserLogin listens on a 127.0.0.1 port, sends the browser (open, or the
// user when open is nil) to signupURL with that callback and a fresh state
// nonce (and machine, the name to enrol this machine under; "" the relay
// makes one; csr, this machine's certificate request), and returns what the
// relay redirects back with. A callback whose state does not match ends the
// login with an error.
func browserLogin(signupURL, machine string, csr []byte, timeout time.Duration, open func(string) error, out io.Writer) (loginResult, error) {
	return browserSignIn(context.Background(), signupURL, machine, csr, timeout, loginSuccessPage, func(fullURL, fingerprint string) {
		if fingerprint != "" {
			fmt.Fprintf(out, "In the browser, confirm the machine only if its key fingerprint is %s\n", fingerprint)
		}
		switch {
		case open == nil:
			fmt.Fprintf(out, "Open this URL in a browser to sign in:\n  %s\n", fullURL)
		case open(fullURL) != nil:
			fmt.Fprintf(out, "Could not open a browser; open this URL to sign in:\n  %s\n", fullURL)
		default:
			fmt.Fprintln(out, "Opened your browser; finish the Google sign-in there.")
		}
	})
}

// errLoginTimeout is a sign-in that the browser did not finish in time.
var errLoginTimeout = errors.New("timed out")

// browserSignIn is browserLogin until ctx ends: show is told the address to
// open and the key's fingerprint, page is what the browser shows at the end.
func browserSignIn(ctx context.Context, signupURL, machine string, csr []byte, timeout time.Duration, page string, show func(fullURL, fingerprint string)) (loginResult, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return loginResult{}, fmt.Errorf("generate state nonce: %w", err)
	}
	state := hex.EncodeToString(nonce)

	u, err := url.Parse(signupURL)
	if err != nil {
		return loginResult{}, fmt.Errorf("parse sign-up URL: %w", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return loginResult{}, fmt.Errorf("bind loopback listener: %w", err)
	}
	callback := fmt.Sprintf("http://127.0.0.1:%d/cb", listener.Addr().(*net.TCPAddr).Port)

	results := make(chan loginResult, 1)
	deliver := func(r loginResult) {
		select {
		case results <- r:
		default: // a result is already pending; later callbacks change nothing
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/cb", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("state") != state {
			http.Error(w, "state mismatch; login aborted", http.StatusBadRequest)
			deliver(loginResult{err: errors.New("state mismatch on callback")})
			return
		}
		if q.Get("chain") == "" {
			http.Error(w, "missing certificate", http.StatusBadRequest)
			deliver(loginResult{err: errors.New("callback arrived without a certificate")})
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintln(w, page) // nosemgrep: no-fprintf-to-responsewriter -- one of two constant pages
		deliver(loginResult{machineID: q.Get("machine_id"), chain: q.Get("chain"), name: q.Get("name"), group: q.Get("group")})
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = server.Serve(listener) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	}()

	q := u.Query()
	q.Set("callback", callback)
	q.Set("state", state)
	if machine != "" {
		q.Set("name", machine)
	}
	if len(csr) > 0 {
		q.Set("csr", base64.RawURLEncoding.EncodeToString(csr))
	}
	u.RawQuery = q.Encode()
	fullURL, fingerprint := u.String(), ""
	if req, err := x509.ParseCertificateRequest(csr); err == nil {
		// The browser's confirmation page names this key: a page naming
		// another is someone else's sign-in (nfltr-relay's
		// /cli-signup/confirm).
		sum := sha256.Sum256(req.RawSubjectPublicKeyInfo)
		fingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	}
	show(fullURL, fingerprint)

	select {
	case r := <-results:
		if r.err != nil {
			return loginResult{}, r.err
		}
		return r, nil
	case <-time.After(timeout):
		return loginResult{}, fmt.Errorf("%w after %s waiting for the browser sign-in", errLoginTimeout, timeout)
	case <-ctx.Done():
		return loginResult{}, context.Cause(ctx)
	}
}

// refusedOverGood prints why this machine is not enrolled over its good
// certificate and returns 1; 0 when it may be (machinecli.RefuseOverGood).
func refusedOverGood(replace bool) int {
	if err := machinecli.RefuseOverGood(replace); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}
