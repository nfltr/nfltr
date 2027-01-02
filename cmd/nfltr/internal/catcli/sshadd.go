// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/sshhosts"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// sshSubs are nfltr ssh's own words. None can be a target, which holds a
// slash: a machine called add is reached as add/ssh. proxy is what an
// entry's ProxyCommand runs, not a command for a person.
var sshSubs = map[string]func([]string) int{
	"add":   sshAddCmd,
	"ls":    sshLsCmd,
	"rm":    sshRmCmd,
	"proxy": sshProxyCmd,
}

var sshSubCommands = []cliutil.SubCmd{
	{Name: "add", Usage: "add <name> [user@]<machine>/<service> | nfltr ssh add <name> --address-file <file>|-", Desc: "Save a machine to your SSH settings: plain ssh <name>, scp and rsync then reach it"},
	{Name: "ls", Usage: "ls", Desc: "List the saved names and the machine each one is for"},
	{Name: "rm", Usage: "rm <name>", Desc: "Remove one saved name (and its address), and nothing else"},
}

const sshAddUsage = `nfltr ssh add — save a machine to your SSH settings

Usage:
  nfltr ssh add <name> [user@]<machine>/<service> [--org o-...]
  nfltr ssh add <name> --address-file <file>|-

Then ssh <name>, scp, rsync and editors that read the SSH settings reach
the machine. ~/.ssh/config gets one Include line at its top; the entries
are in a file of nfltr's own. A name your SSH settings already have is
refused.

A machine of an organisation is asked for now, so it has to be online. The
entry is for that machine, not for its name: once it is renamed or
replaced, ssh <name> refuses. No secret is saved: every connection is
checked against the organisation's rules, and ssh checks the machine's
host certificate as nfltr ssh does, with no first question.

An nf1... address is a secret, so it is never an argument: give a file
only you can read, or - to paste it. It is kept in a file only you can read
(mode 0600) in nfltr's directory, and is not in the SSH settings. ssh asks
about the host key the first time, as for any new machine.

Examples:
  nfltr ssh add build-box build-box/ssh
  nfltr ssh add customer-db admin@db-1/ssh --org o-...
  nfltr ssh add lab --address-file ~/ssh.addr

Flags:
`

const sshLsUsage = `nfltr ssh ls — the machines saved to your SSH settings

Usage:
  nfltr ssh ls

Examples:
  nfltr ssh ls
`

const sshRmUsage = `nfltr ssh rm — remove one saved machine from your SSH settings

Usage:
  nfltr ssh rm <name>

Examples:
  nfltr ssh rm build-box
`

const sshProxyUsage = `nfltr ssh proxy — the ProxyCommand of an entry nfltr ssh add made

Usage:
  nfltr ssh proxy <name>
`

// sshStore is this user's entries; self is the nfltr they run.
func sshStore() (sshhosts.Store, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return sshhosts.Store{}, err
	}
	self, err := lastingSelf()
	if err != nil {
		return sshhosts.Store{}, err
	}
	dir, err := filepath.Abs(filepath.Join(filepath.Dir(cliconfig.ConfigPath()), "ssh"))
	return sshhosts.Store{Dir: dir, Home: home, Nfltr: self, SSH: []string{"ssh"}, Sys: "/etc/ssh/ssh_config"}, err
}

// lastingSelf is this nfltr's path for a later run: the one on PATH when it
// is this binary (a package manager's link outlives the versioned file it
// points to), else the binary's own.
func lastingSelf() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if p, err := exec.LookPath("nfltr"); err == nil && filepath.IsAbs(p) {
		a, aerr := os.Stat(p)
		b, berr := os.Stat(self)
		if aerr == nil && berr == nil && os.SameFile(a, b) {
			return p, nil
		}
	}
	return self, nil
}

// sshSubFlags parses a subcommand's args: want positional arguments.
func sshSubFlags(fs *flag.FlagSet, usage string, args []string, want int, needs string) (rest []string, code int) {
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, usage)
		fs.PrintDefaults()
	}
	rest, err := cliutil.ParseInterspersed(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return nil, 0
	}
	if err == nil && len(rest) != want {
		err = errors.New(needs)
	}
	if err != nil {
		return nil, sshFail(err)
	}
	return rest, -1
}

func sshFail(err error) int {
	fmt.Fprintf(os.Stderr, "Error: %v\n", termtext.Long(err.Error()))
	return 1
}

func sshAddCmd(args []string) int {
	fs := flag.NewFlagSet("nfltr ssh add", flag.ContinueOnError)
	org := fs.String("org", "", transportcli.OrgUsage)
	addrFile := fs.String("address-file", "", "save the nf1... address in this `file` (mode 0600), or the one given on stdin with -; an address is a secret, refused on the command line")
	want, needs := 2, "want a name and a machine: nfltr ssh add <name> <machine>/<service>, or nfltr ssh add <name> --address-file <file> for an nf1... address"
	for _, a := range args {
		if n, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "="); strings.HasPrefix(a, "-") && n == "address-file" {
			want = 1
		}
	}
	rest, code := sshSubFlags(fs, sshAddUsage, args, want, needs)
	if code >= 0 {
		return code
	}
	if runtime.GOOS == "windows" { // its ProxyCommand runs in cmd.exe, which quotes otherwise
		return sshFail(errors.New("nfltr ssh add does not write Windows' SSH settings: use nfltr ssh <machine>/<service>"))
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		return sshFail(fmt.Errorf("no ssh on PATH: %w", err))
	}
	s, err := sshStore()
	if err != nil {
		return sshFail(err)
	}
	name := rest[0]
	if err := s.Free(name); err != nil {
		return sshFail(err)
	}
	var e sshhosts.Entry
	address := ""
	if want == 1 {
		if *org != "" {
			return sshFail(errors.New("--org: an nf1 address names its own machine; drop --org"))
		}
		e, address, err = addressEntry(name, *addrFile)
	} else {
		e, code, err = machineEntry(name, rest[1], *org)
		if err == nil && code != 0 {
			return code
		}
	}
	if err == nil {
		err = s.Add(e, address)
	}
	if err != nil {
		return sshFail(err)
	}
	fmt.Printf("Saved %s for %s.\n", name, e)
	if address != "" {
		fmt.Println("The first time, ssh shows the machine's host key and asks: compare it with the one on the machine (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub there).")
	}
	fmt.Printf("Next: ssh %s\n", name)
	return 0
}

// addressEntry is name's entry for the nf1 address file holds ("-": stdin).
// Its host key's name is the address's, so another address under the same
// name later is another host to ssh.
func addressEntry(name, file string) (sshhosts.Entry, string, error) {
	if file == "-" && term.IsTerminal(int(os.Stdin.Fd())) { // #nosec G115 -- a file descriptor
		fmt.Fprint(os.Stderr, "Paste the nf1... address and press Enter (it is not shown): ")
		b, err := term.ReadPassword(int(os.Stdin.Fd())) // #nosec G115 -- a file descriptor
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return sshhosts.Entry{}, "", err
		}
		return addressEntryOf(name, strings.TrimSpace(string(b)))
	}
	text, err := cliutil.ReadSecretArg(file, "nf1 address", os.Stdin)
	if err != nil {
		return sshhosts.Entry{}, "", fmt.Errorf("--address-file: %w", err)
	}
	return addressEntryOf(name, text)
}

func addressEntryOf(name, text string) (sshhosts.Entry, string, error) {
	d, err := transportcli.ParseDest(text)
	if err == nil && !d.IsAddress() {
		err = errors.New("want an nf1... address (nfltr serve --address --address-file writes one)")
	}
	if err != nil {
		return sshhosts.Entry{}, "", err
	}
	a := d.Fixed.Address
	sum := sha256.Sum256(append([]byte(a.Relay+"\x00"), a.RID[:]...)) // what the relay sees: no secret
	return sshhosts.Entry{Name: name, Address: d.String(), HostKeyAlias: name + "." + hex.EncodeToString(sum[:8]) + ".nf1." + svcname.Suffix}, text, nil
}

// machineEntry is name's entry for target ([user@]<machine>/<service>) of
// organisation orgID ("": this machine's own): the machine that answers
// for it now, by the id in its checked certificate. code is the exit
// status of a session that did not open, already reported.
func machineEntry(name, target, orgID string) (e sshhosts.Entry, code int, err error) {
	user := ""
	if u, t, ok := strings.Cut(target, "@"); ok {
		user, target = u, t
		if user == "" {
			return e, 0, errors.New("want [user@]<machine>/<service>")
		}
	}
	if err := sshhosts.ValidUser(user); err != nil {
		return e, 0, err
	}
	d, err := transportcli.ParseDest(target)
	if err == nil && d.IsAddress() {
		err = errors.New("an nf1 address is a secret, and a command line is visible to every user of this machine: put it in a file only you can read (chmod 600) and give --address-file <file>, or --address-file - to paste it")
	}
	if err != nil {
		return e, 0, err
	}
	own, err := transportcli.ClientOrg(false)
	if err != nil {
		return e, 0, err
	}
	if own == nil {
		return e, 0, errors.New("this machine is in no organisation, so it cannot check which machine answers: join one (nfltr login, or nfltr join with a code), or save an nf1... address with --address-file <file>")
	}
	if orgID == "" {
		orgID = own.OrgID()
	}
	if d, err = d.InOrg(orgID); err != nil {
		return e, 0, err
	}
	e = sshhosts.Entry{Name: name, Target: target, Org: orgID, User: user, HostKeyAlias: orgid.MachineDNS(d.Name.Where, orgID)}
	code = savedSession(e, own.OrgID(), func(i nfnet.Info) error {
		switch {
		case i.Instance != d.Name.Where:
			return fmt.Errorf("%s is a group, and an entry is for one machine: name the machine, %s/%s", d.Name.Where, i.Instance, d.Name.Service)
		case i.Machine == "":
			return fmt.Errorf("%s's certificate has no machine id, so a machine that takes its name later could not be told apart. It gets one when its certificate is renewed while it is signed in: run nfltr login there, then nfltr join again", d.Name.Where)
		}
		e.Machine = i.Machine
		var err error
		e.KnownHosts, e.Revoked, err = pinHost(d, own.OrgID())
		return err
	}).Probe()
	return e, code, nil
}

// pinHost writes the files ssh checks d's host certificate against, as
// nfltr ssh does before it starts ssh: the organisation's CA and, for this
// machine's own organisation, the revoked machines.
func pinHost(d transportcli.Dest, own string) (knownHosts, revoked string, err error) {
	if d.Org != own {
		id, err := transportcli.ClientOrg(false)
		if err != nil {
			return "", "", err
		}
		knownHosts, err = pinCrossCA(id, d)
		return knownHosts, "", err
	}
	m, err := transportcli.OrgMachine()
	if err != nil {
		return "", "", err
	}
	return pinOwn(m)
}

func pinOwn(m *orgmachine.Machine) (knownHosts, revoked string, err error) {
	if revoked, err = m.KRL(); err == nil {
		knownHosts, err = pinOrgCA(m, time.Now())
	}
	return knownHosts, revoked, err
}

// savedSession is how e's sessions run; own is this machine's organisation.
func savedSession(e sshhosts.Entry, own string, check func(nfnet.Info) error) connectcli.Saved {
	args := []string{e.Target}
	if e.Org != own {
		args = append(args, "--org="+e.Org)
	}
	return connectcli.Saved{Args: args, Check: check}
}

func sshLsCmd(args []string) int {
	if _, code := sshSubFlags(flag.NewFlagSet("nfltr ssh ls", flag.ContinueOnError), sshLsUsage, args, 0, "nfltr ssh ls takes no argument"); code >= 0 {
		return code
	}
	s, err := sshStore()
	if err != nil {
		return sshFail(err)
	}
	es, err := s.List()
	if len(es) == 0 && err == nil {
		fmt.Println("No saved machines. Save one: nfltr ssh add <name> <machine>/<service>")
		return 0
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tMACHINE\tUSER\tORGANISATION")
	for _, e := range es {
		what := e.Target
		if what == "" {
			what = e.Address
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", termtext.Safe(e.Name), what, dash(e.User), dash(termtext.Safe(e.Org)))
	}
	_ = w.Flush()
	if err != nil {
		return sshFail(err)
	}
	return 0
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func sshRmCmd(args []string) int {
	rest, code := sshSubFlags(flag.NewFlagSet("nfltr ssh rm", flag.ContinueOnError), sshRmUsage, args, 1, "want one name: nfltr ssh rm <name> (nfltr ssh ls lists them)")
	if code >= 0 {
		return code
	}
	s, err := sshStore()
	if err == nil {
		err = s.Remove(rest[0])
	}
	if errors.Is(err, sshhosts.ErrNoEntry) {
		err = fmt.Errorf("nfltr saved no %q: nfltr ssh ls lists what it saved", rest[0])
	}
	if err != nil {
		return sshFail(err)
	}
	fmt.Printf("Removed %s.\n", rest[0])
	return 0
}

// sshProxyCmd is `nfltr ssh proxy <name>`, an entry's ProxyCommand: one
// session to the entry's machine, checked before any byte passes. ssh
// reads its known hosts only after the server's first bytes, so the files
// it checks the host certificate against are written fresh by then.
func sshProxyCmd(args []string) int {
	rest, code := sshSubFlags(flag.NewFlagSet("nfltr ssh proxy", flag.ContinueOnError), sshProxyUsage, args, 1, "want one name (nfltr ssh ls lists them)")
	if code >= 0 {
		return code
	}
	s, err := sshStore()
	if err != nil {
		return sshFail(err)
	}
	e, err := s.Get(rest[0])
	if errors.Is(err, sshhosts.ErrNoEntry) {
		err = fmt.Errorf("nfltr has no saved machine %q in %s: save it with nfltr ssh add %s <machine>/<service>", rest[0], s.Dir, rest[0])
	}
	if err != nil {
		return sshFail(err)
	}
	if e.Address != "" {
		return connectcli.Saved{Args: []string{"--address-file", s.AddressFile(e.Name)}, Explain: addressExplain(e.Name)}.Proxy()
	}
	own, err := transportcli.ClientOrg(false)
	if err == nil && own == nil {
		err = fmt.Errorf("%s is a machine of organisation %s, and this machine is in none now: join it again (nfltr join)", e.Name, e.Org)
	}
	if err != nil {
		return sshFail(err)
	}
	d, err := transportcli.ParseDest(e.Target)
	if err == nil {
		d, err = d.InOrg(e.Org)
	}
	if err != nil {
		return sshFail(err)
	}
	saved := savedSession(e, own.OrgID(), func(i nfnet.Info) error {
		if err := sameMachine(e, i); err != nil {
			return err
		}
		_, _, err := pinHost(d, own.OrgID())
		return err
	})
	saved.Explain = machineExplain(e)
	return saved.Proxy()
}

// sameMachine refuses any machine but the one e was saved for, whatever
// name it has now.
func sameMachine(e sshhosts.Entry, i nfnet.Info) error {
	if e.Machine != "" && i.Machine == e.Machine {
		return nil
	}
	return fmt.Errorf("%s is not the machine %s was saved for: that one was renamed or replaced. If you expect that, save it again: %s", e.Target, e.Name, addAgain(e))
}

// addAgain are the commands that save e for the machine that has its name
// now, on one line: a terminal gets an event's message as one (Events.Emit).
func addAgain(e sshhosts.Entry) string {
	target := e.Target
	if e.User != "" {
		target = e.User + "@" + target
	}
	return "nfltr ssh rm " + e.Name + ", then nfltr ssh add " + e.Name + " " + target + " --org " + e.Org
}

// machineExplain adds, to a name nobody has now, what may have become of
// e's machine.
func machineExplain(e sshhosts.Entry) func(code, message string) string {
	return func(code, message string) string {
		if code != nfnet.CodeNotFound.String() || strings.Contains(message, "is online and serves no") {
			return message
		}
		return message + ". If it was renamed, " + e.Name + " does not follow it: nfltr ssh rm " + e.Name + ", then nfltr ssh add " + e.Name + " <its new name>/<service>"
	}
}

// addressExplain adds the next step when an address no longer opens.
func addressExplain(name string) func(code, message string) string {
	return func(code, message string) string {
		switch code {
		case nfnet.CodeNotFound.String(), nfnet.CodeE2EEPinMismatch.String(), nfnet.CodeE2EEClientRefused.String():
			return message + ". If the machine serves a new address now, save that one: nfltr ssh rm " + name + ", then nfltr ssh add " + name + " --address-file <file>"
		}
		return message
	}
}
