// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

const sshUsage = `nfltr ssh — ssh to a service nfltr serve --ssh serves

Usage:
  nfltr ssh [flags] [user@]<target> [-- ssh args]
  nfltr ssh add <name> [user@]<machine>/<service>    then plain ssh <name> works
  nfltr ssh ls
  nfltr ssh rm <name>

Runs the system ssh with ProxyCommand nfltr pipe <target>: no
~/.ssh/config entry is needed. nfltr serve --ssh serves in organisation
mode, so the session is TLS with this machine's organisation certificate
around SSH, and the organisation's access rules decide who reaches the
service and who gets its shell with no SSH key: a machine a rule names
for that machine and that service (on the root's machine: nfltr access
allow <this machine> <machine>/<service>; a rule for every service, as
all all/*, gives no shell), else a key the machine holds. On a machine enrolled in an
organisation (nfltr join) ssh checks the host certificate of the
machine the target names (<machine>/<service>: a machine, never a group,
whose name in the organisation is the host's) against the organisation's
CA, which nfltr ssh pins itself from this machine's enrolment (never from
the relay), with no first-use prompt, and refuses a revoked machine (RevokedHostKeys:
the KRL this machine keeps of the organisation's CRL); elsewhere ssh asks
on first use as usual.

The target is a machine of your own organisation. A machine of another
organisation, on a grant it gave this machine, is reached with --org and
that organisation's id, and is checked against that organisation's CA.

nfltr ssh add saves a machine to your SSH settings: ssh, scp, rsync and
editors that read them then reach it by the saved name, checked as here
(nfltr ssh add --help).

The flags are nfltr pipe's and go to the pipe ssh runs; arguments
after -- go to ssh. Exit status: nfltr pipe's before ssh starts
(1 usage, 2 auth), then ssh's.

Examples:
  nfltr ssh web-1/ssh
  nfltr ssh --org o-... db-1/ssh
  nfltr ssh admin@home/ssh -- -L 8080:localhost:80

Flags:
`

// SSHCmd implements `nfltr ssh`.
func SSHCmd(args []string) int {
	if len(args) > 0 { // a target holds a /, so a machine called add is still add/ssh
		if run, ok := sshSubs[args[0]]; ok {
			return run(args[1:])
		}
	}
	fs := connectcli.PipeFlagSet("nfltr ssh")
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, sshUsage)
		fs.PrintDefaults()
	}
	var sshArgs []string
	if i := indexOf(args, "--"); i >= 0 {
		args, sshArgs = args[:i], args[i+1:]
	}
	if err := cliutil.ParseFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	rest := fs.Args()
	if len(rest) != 1 {
		fmt.Fprintln(os.Stderr, "Error: want one [user@]<target>; ssh arguments go after --")
		return 1
	}
	user, target := "", rest[0]
	if i := strings.LastIndex(target, "@"); i >= 0 && strings.Contains(target[i:], "/") {
		user, target = target[:i], target[i+1:]
	}
	n, err := svcname.Parse(target)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error: want [user@]<machine>/<service>: ssh checks one machine's host key")
		return 1
	}
	org, err := transportcli.ClientOrg(false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 2
	}
	dest, err := transportcli.Dest{Name: n}.InOrg(fs.Lookup("org").Value.String())
	if err == nil && dest.Org != "" && org == nil {
		err = transportcli.ErrOrgNeedsOrg
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 1
	}
	var pipe []string
	fs.Visit(func(f *flag.Flag) {
		pipe = append(pipe, "--"+f.Name+"="+f.Value.String())
	})
	orgID, krl, knownHosts, clientName := "", "", "", ""
	switch {
	case dest.Org != "" && dest.Org != org.OrgID():
		orgID = dest.Org
		// With no live grant (none yet, revoked, another service) there is
		// no session, and maybe no CA to pin: refused in pipe's words.
		if code := connectcli.PipeRefusal(append(slices.Clone(pipe), target)); code >= 0 {
			return code
		}
		if knownHosts, err = pinCrossCA(org, dest); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", termtext.Long(err.Error()))
			return 2
		}
	case org != nil:
		orgID = org.OrgID()
		m, err := transportcli.OrgMachine()
		if err == nil {
			if leaf, _ := m.Current(); leaf != nil {
				clientName = leaf.Subject.CommonName // the name a rule gives the shell to
			}
			krl, err = m.KRL()
		}
		if err == nil {
			knownHosts, err = pinOrgCA(m, time.Now())
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", termtext.Long(err.Error()))
			return 2
		}
	}
	self, err := os.Executable()
	if err != nil {
		self = "nfltr"
	}
	argv, err := sshArgv(self, pipe, user, target, n.Where, orgID, krl, knownHosts, sshArgs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 1
	}
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: no ssh on PATH: %v\n", termtext.Long(err.Error()))
		return 1
	}
	cmd := exec.Command(ssh, argv...) // #nosec G204 -- the ssh on PATH, no shell; argv is the user's own target and ssh arguments plus a shell-quoted ProxyCommand
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if connectcli.StderrFormat(os.Stderr) == connectcli.FormatNone { // teeStderr hides the terminal from the pipe
		cmd.Env = append(os.Environ(), connectcli.StderrTerminalEnv+"=1")
	}
	end := teeStderr(cmd)
	err = cmd.Run()
	hint := sshDeniedHint(end(), clientName, n.Where, n.Service)
	if hint != "" && dest.Org != "" && dest.Org != org.OrgID() {
		hint = sshDeniedCross(n.Where, n.Service)
	}
	if hint != "" {
		fmt.Fprintln(os.Stderr, hint)
	}
	if err != nil {
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			return ee.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "Error: ssh: %v\n", termtext.Long(err.Error()))
		return 1
	}
	return 0
}

// sshStderrTail is how much of ssh's last words nfltr ssh keeps to read its
// refusal from.
const sshStderrTail = 4096

// teeStderr passes cmd's stderr on to this process's as it comes and keeps
// its tail; end, called once cmd ended, returns that tail. cmd gets a pipe
// of its own (an *os.File, so cmd.Run waits for the process only): a
// process ssh leaves behind (a ControlPersist master) holds end back for at
// most sshStderrWait. With no pipe to be had, stderr stays as it is and
// the tail is empty.
func teeStderr(cmd *exec.Cmd) (end func() string) {
	r, w, err := os.Pipe()
	if err != nil {
		return func() string { return "" }
	}
	cmd.Stderr = w
	var tail []byte
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, err := r.Read(buf)
			_, _ = os.Stderr.Write(buf[:n])
			if tail = append(tail, buf[:n]...); len(tail) > sshStderrTail {
				tail = tail[len(tail)-sshStderrTail:]
			}
			if err != nil {
				return
			}
		}
	}()
	return func() string {
		_ = w.Close()
		select {
		case <-done:
			return string(tail)
		case <-time.After(sshStderrWait):
			return "" // still written by what ssh left running: not read
		}
	}
}

// sshStderrWait is how long nfltr ssh waits, after ssh ended, for the rest
// of its stderr.
const sshStderrWait = 2 * time.Second

// sshDeniedHint is the next step after ssh's words said (its stderr's
// tail) when the machine's SSH server gave no shell: no access rule names
// this machine (client, its name in the organisation; "" when it has none)
// for the machine's service, and the server took none of its keys. "" for
// any other end. ssh itself says only "Permission denied (publickey)".
func sshDeniedHint(said, client, machine, service string) string {
	if !strings.Contains(said, "Permission denied (publickey") || strings.Contains(said, noShell) { // the server said it (sshDenied)
		return ""
	}
	if client == "" {
		client = "<this machine>"
	}
	return sshNoShell(client, machine, service)
}

// noShell is in both refusals (sshNoShell, sshDeniedCross).
const noShell = " no shell: "

// sshNoShell is the next step of client, which machine's service gave no
// shell by a rule or a key.
func sshNoShell(client, machine, service string) string {
	return "nfltr ssh: " + machine + " gives " + client + noShell + "no access rule names " + client + " for " + machine + "/" + service +
		" (a rule for every service, as all all/*, opens the service and gives no shell). On the organisation root's machine run:\n" +
		"  nfltr access allow " + client + " " + machine + "/" + service + "\n" +
		"then run this again. Or log in with an SSH key: add this machine's public key (cat ~/.ssh/id_ed25519.pub prints it) to the authorized_keys file that " +
		machine + "'s nfltr serve " + service + " --ssh reads."
}

// sshDeniedCross is sshDeniedHint's next step on a machine of another
// organisation (--org), reached by a grant: no rule of that organisation
// names this machine, so only a key logs it in.
func sshDeniedCross(machine, service string) string {
	return "nfltr ssh: the grant opens " + machine + "/" + service + " and gives" + noShell + "another organisation's machine logs in with an SSH key only. Print this machine's public key:\n" +
		"  cat ~/.ssh/id_ed25519.pub\n" +
		"(ssh-keygen -t ed25519 makes one when it has none), ask them to add it to the authorized_keys file that " + machine + "'s nfltr serve " + service + " --ssh reads, then run this again."
}

// sshArgv is ssh's arguments: the pipe as ProxyCommand, and the host key
// checked under the organisation's name of the machine the target names
// (orgID set: StrictHostKeyChecking yes, no first use, the revoked
// machines in krl, the organisation's CA in knownHosts) or under the
// target itself. krl is "" for another organisation's machine: the pipe's
// TLS session refuses it by that organisation's CRL before ssh starts.
func sshArgv(self string, pipe []string, user, target, machine, orgID, krl, knownHosts string, extra []string) ([]string, error) {
	host := strings.NewReplacer("/", ".", "@", ".").Replace(target)
	alias := host
	strict := ""
	if orgID != "" {
		if err := orgpki.ValidLabel("organisation machine name", machine); err != nil {
			return nil, err
		}
		alias, strict = orgid.MachineDNS(machine, orgID), "yes"
	}
	proxy := []string{cliutil.ShellQuote(self), "pipe"}
	for _, a := range pipe {
		proxy = append(proxy, cliutil.ShellQuote(a))
	}
	proxy = append(proxy, cliutil.ShellQuote(target))
	argv := []string{"-o", "ProxyCommand=" + strings.ReplaceAll(strings.Join(proxy, " "), "%", "%%"), "-o", "HostKeyAlias=" + alias}
	if strict != "" {
		argv = append(argv, "-o", "StrictHostKeyChecking="+strict, "-o", `UserKnownHostsFile="`+strings.ReplaceAll(knownHosts, "%", "%%")+`"`)
		if krl != "" {
			argv = append(argv, "-o", `RevokedHostKeys="`+strings.ReplaceAll(krl, "%", "%%")+`"`)
		}
	}
	if user != "" {
		argv = append(argv, "-l", user)
	}
	return append(append(argv, host), extra...), nil
}

// knownHostsFile is the known_hosts file nfltr ssh keeps in the machine's
// organisation directory: the organisation's CA alone.
const knownHostsFile = "ssh_known_hosts"

// pinOrgCA writes the organisation's SSH host CA, as m trusts it at now
// (its own chain under the root, the CRL current; never from the relay),
// as the one @cert-authority line for *.<org id>.internal of the
// known_hosts file nfltr ssh passes ssh, and returns its path. Each run
// writes it again: after a root rotation the issuer's key is new.
func pinOrgCA(m *orgmachine.Machine, now time.Time) (string, error) {
	ca, err := m.HostCA(now)
	if err != nil {
		return "", err
	}
	return writeKnownHosts(filepath.Join(m.Dir(), knownHostsFile), m.OrgID(), ca)
}

// pinCrossCA is pinOrgCA for d, a machine of the organisation d.Org that
// granted id's machine access (SSHCmd asks connectcli.PipeRefusal first):
// that organisation's CA, its issuer's key under the root its id names, in
// a file of its own.
func pinCrossCA(id *orgid.Identity, d transportcli.Dest) (string, error) {
	issuer := id.CrossIssuer(d.Org)
	if issuer == nil {
		return "", fmt.Errorf("this machine holds no grant of organisation %s; ask for it: nfltr access request %s --org %s --reason WHY", d.Org, d, d.Org)
	}
	ca, err := orgpki.HostCA(issuer)
	if err != nil {
		return "", err
	}
	m, err := transportcli.OrgMachine()
	if err != nil {
		return "", err
	}
	return writeKnownHosts(filepath.Join(m.Dir(), knownHostsFile+"."+d.Org), d.Org, ca)
}

// writeKnownHosts writes ca as the one CA of organisation orgID's machines
// to the known_hosts file path, and returns path.
func writeKnownHosts(path, orgID string, ca ssh.PublicKey) (string, error) {
	line := "@cert-authority *." + orgid.Domain(orgID) + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ca))) + "\n"
	if err := atomicfile.Write(path, []byte(line), 0o644); err != nil { // #nosec G306 -- a public key, read by ssh
		return "", err
	}
	return path, nil
}

func indexOf(args []string, s string) int {
	for i, a := range args {
		if a == s {
			return i
		}
	}
	return -1
}
