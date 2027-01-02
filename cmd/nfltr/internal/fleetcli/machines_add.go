// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetcli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
	"github.com/nfltr/nfltr/internal/platform/proxyurl"
)

// machinesAdd is `nfltr machines add <name> [--group g] [--may p]
// [--uses n] [--ttl d] [--yes]`, on a machine of the organisation: one
// machine code (the relay's enrolment code for name, an organisation
// code, the fingerprints, and this machine's own relay when it set one),
// which `nfltr join` on the new machine reads. With no more flags the
// organisation code is for that one name and one machine, lasts 15
// minutes (the relay's enrolment code's life, nfltr-relay's
// security.EnrolCodeTTL, and orgcli.JoinBundleTTL) and names no power:
// the machine it enrols has no admin powers. --may, --uses,
// --ttl and a name ending in * widen it (relay spec/codescope); each
// asks one confirmation naming what is handed on, at a terminal or with
// --yes, after the scope was found inside this machine's own and before
// anything is signed. On a machine with no organisation the code is the
// relay's half alone, for name in the relay group --group (none: the
// account's default group); with one, the organisation's signed map
// gives the groups and the relay gets none.
func machinesAdd(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("nfltr machines add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	group := fs.String("group", "", "its organisation `groups`, comma separated (default all, or this machine's groups when it may not hand on group all); with no organisation here, its relay group (default: the account's)")
	may := fs.String("may", "", "what the new machine may do for the organisation, comma separated `powers`: approve (answer access requests), admin (administer the organisation), enrol (add machines), manage-own (revoke your other machines); default none")
	uses := fs.Int("uses", 1, "how many `machines` the code enrols (1 to 1000)")
	ttl := fs.Duration("ttl", orgcli.JoinBundleTTL, "how long the code works (at most 720h)")
	yes := fs.Bool("yes", false, "hand on what --may, --uses, --ttl or a name ending in * widen without asking: for a run with no terminal")
	_ = fs.Bool("review", false, "no longer does anything: nfltr join reads what a code makes of the machine from the organisation's signed member log")
	fs.Usage = func() { fmt.Fprint(stderr, machinesUsage) }
	if err := cliutil.ParseFlags(fs, cliutil.ReorderArgs(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprint(stderr, machinesUsage)
		return 2
	}
	name := fs.Arg(0)
	ask := orgcli.CodeAsk{Name: name, Groups: *group, May: splitComma(*may), Uses: *uses, TTL: *ttl}
	if *uses < 1 {
		fmt.Fprintf(stderr, "nfltr machines add: --uses %d: a code enrols 1 to 1000 machines: nfltr machines add %s --uses 2; nothing was made\n", *uses, name)
		return 1
	}
	ask.Confirm = func(m orgcli.CodeMade) error { return confirmWider(m, *yes, stderr) }
	// The organisation half first: it is local, and refuses a known name,
	// a group outside the organisation's or a scope outside this
	// machine's own before the relay mints anything.
	bundle, made, inOrg, err := orgcli.MintScoped(ask, time.Now())
	if err != nil {
		return fail(stderr, "machines add", err)
	}
	if !inOrg && (len(ask.May) > 0 || *uses != 1 || *ttl != orgcli.JoinBundleTTL || strings.HasSuffix(name, "*")) {
		fmt.Fprintf(stderr, "nfltr machines add: this machine is in no organisation, and --may, --uses, --ttl and a name ending in * are an organisation code's: nfltr machines add %s (the relay's code alone); nothing was made\n", strings.TrimSuffix(name, "*"))
		return 1
	}
	relayGroup := ""
	if !inOrg {
		relayGroup = *group
	}
	// A relay you run mints codes for its admin machine only (nfltr-relay's
	// keyfile_mint.go; an older one for none): elsewhere the code carries
	// the organisation's half only, for a machine enrolled at the relay
	// already. So does a code for several machines: the relay's enrolment
	// code is for one machine of one name.
	teststep.Here("machines-add/relay-code")
	var code string
	var relayErr error // the relay made no half of an organisation's code that stands
	if !made.Wide() {
		code, err = MintCode(getenv, name, relayGroup)
		if se, ok := errors.AsType[fleetapi.StatusError](err); ok && inOrg && (se.Status == http.StatusNotFound || se.Status == http.StatusForbidden) && ownRelayAPI(getenv) {
			code, err = "", nil
			fmt.Fprintf(stderr, "Your relay mints enrolment codes only for its admin machine, which this is not. Unless %s is enrolled there already, first on the relay run %s; on %s run nfltr join with the code it prints, then nfltr join again with the code below.\n", name, relayCodeCmd(getenv, name), name)
		}
		if err != nil && !inOrg {
			return fail(stderr, "machines add", err)
		}
		relayErr = err
	}
	m := orgcli.MachineCode{Code: code, Name: name}
	if inOrg {
		m.Join = []byte(bundle)
	}
	if cfg := cliconfig.LoadConfig(); strings.TrimSpace(cfg.Server) != "" {
		m.Relay, m.Proxy, m.Pin = cfg.Server, cfg.ProxyURL, cliconfig.RelayCertPin(getenv)
	}
	teststep.Here("machines-add/print")
	fmt.Fprintln(stdout, orgcli.FormatMachineCode(m))
	if !inOrg {
		fmt.Fprintf(stderr, "On %s, run nfltr join and paste this code. It works once, within 15 minutes.\n", name)
		return 0
	}
	fmt.Fprintln(stderr, madeLine(made))
	if relayErr != nil {
		ownCmd := ""
		if m.Relay != "" && !proxyurl.IsHostedRelay(m.Relay) {
			ownCmd = relayCodeCmd(getenv, name)
		}
		return fail(stderr, "machines add", relayless(made, relayErr, ownCmd))
	}
	fmt.Fprintln(stderr, nextLine(made))
	return 0
}

// relayCodeCmd makes name's enrolment code on a relay of one's own, in this
// machine's account: without --account the relay starts a new one, which
// the organisation's code cannot join.
func relayCodeCmd(getenv func(string) string, name string) string {
	account := "<a machine of this account>"
	if mc := machinecli.ForRelay(getenv("NFLTR_SERVER")); mc != nil {
		account = mc.MachineID()
	}
	return "nfltr relay machines code --data-dir <its data dir> --name " + name + " --account " + account
}

// relayless says of the organisation's code m, shown, that the relay made
// no enrolment code to go with it (err), and what the new machine runs
// instead: at a relay of one's own (ownCmd, its relayCodeCmd; else "") that
// relay's code first, at nfltr.xyz the sign-in in the browser.
func relayless(m orgcli.CodeMade, err error, ownCmd string) error {
	do := fmt.Sprintf("on %s run nfltr login --join - and paste this code (it signs the machine in, then joins)", m.Name)
	if ownCmd != "" {
		do = fmt.Sprintf("on the relay run %s, then on %s nfltr join with the code it prints and nfltr join again with this one", ownCmd, m.Name)
	}
	return fmt.Errorf("the code above stands, but the relay did not make the enrolment code that goes with it: %w; to finish, %s within %s.%s", err, do, lifeOf(m), endOf(m))
}

// splitComma is the comma separated list s, without empty parts.
func splitComma(s string) []string {
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// mayWords is what a machine holding the power does for the organisation.
var mayWords = map[string]string{"approve": "answer access requests", "admin": "administer the organisation", "enrol": "add machines", "manage-own": "revoke your other machines"}

// madeLine says what the code just made enrols: the names, the groups
// and what the machine may do for the organisation.
func madeLine(m orgcli.CodeMade) string {
	who := m.Name
	if p, wild := strings.CutSuffix(m.Name, "*"); wild {
		who = "A machine of any name"
		if p != "" {
			who = "A machine named " + p + "..."
		}
	}
	if len(m.May) == 0 {
		return fmt.Sprintf("%s joins group %s: it uses and serves what your access rules allow. It has no admin powers; --may admin gives them.", who, strings.Join(m.Groups, ","))
	}
	var does []string
	for _, p := range m.May {
		does = append(does, mayWords[p])
	}
	return fmt.Sprintf("%s joins group %s and may %s for you.", who, strings.Join(m.Groups, ","), strings.Join(does, ", "))
}

// lifeOf is how long the code m works, in words.
func lifeOf(m orgcli.CodeMade) string {
	if m.TTL == orgcli.JoinBundleTTL {
		return "15 minutes"
	}
	return m.TTL.String()
}

// endOf names the command that ends the code m ("": it has no id).
func endOf(m orgcli.CodeMade) string {
	if m.ID == "" {
		return ""
	}
	return " To end it before: nfltr machines cancel " + m.ID
}

// nextLine is the next step after a code was made, and how to end it.
func nextLine(m orgcli.CodeMade) string {
	life, end := lifeOf(m), endOf(m)
	if !m.Wide() {
		relay := ""
		if m.TTL > orgcli.JoinBundleTTL {
			relay = " Its relay enrolment lasts 15 minutes: after that the new machine signs in first (nfltr login --join -)."
		}
		return fmt.Sprintf("On %s, run nfltr join and paste this code. It works once, within %s.%s%s", m.Name, life, relay, end)
	}
	on, works := "On each machine", fmt.Sprintf("%d machines", m.Uses)
	if m.Uses == 1 {
		on, works = "On the machine", "one machine"
	}
	return fmt.Sprintf("%s, signed in to the relay (nfltr login --join - signs in and joins), run nfltr join --machine NAME and paste this code. It works for %s, within %s.%s", on, works, life, end)
}

// widenings are the questions a code wider than the default asks, one
// for each of --may, --uses, --ttl and a name ending in *: what is handed
// on to whoever holds the code.
func widenings(m orgcli.CodeMade) []string {
	var qs []string
	if len(m.May) > 0 {
		var does []string
		for _, p := range m.May {
			does = append(does, p+" ("+mayWords[p]+")")
		}
		qs = append(qs, fmt.Sprintf("--may %s: a machine that joins with this code may %s for you.", strings.Join(m.May, ","), strings.Join(does, ", ")))
	}
	if m.Uses > 1 {
		qs = append(qs, fmt.Sprintf("--uses %d: whoever holds this code joins up to %d machines with it, not one.", m.Uses, m.Uses))
	}
	if m.TTL > orgcli.JoinBundleTTL {
		qs = append(qs, fmt.Sprintf("--ttl %s: this code works for %s, not 15 minutes.", m.TTL, m.TTL))
	}
	if p, wild := strings.CutSuffix(m.Name, "*"); wild {
		names := "any name beginning " + p
		if p == "" {
			names = "any name"
		}
		qs = append(qs, fmt.Sprintf("%s: a machine that joins with this code takes %s.", m.Name, names))
	}
	return qs
}

// confirmAt asks a yes/no question at the terminal (orgcli.Confirm; an
// error with none attached). Tests replace it.
var confirmAt = orgcli.Confirm

// confirmWider asks each of m's widenings once; with yes it asks nothing.
// With no terminal it refuses, naming --yes; a no makes nothing.
func confirmWider(m orgcli.CodeMade, yes bool, stderr io.Writer) error {
	for _, q := range widenings(m) {
		if yes {
			continue
		}
		ok, err := confirmAt(q + " Hand that on? [y/N] ")
		if err != nil {
			return fmt.Errorf("%s That asks at a terminal, and none is attached (%v): run it in one, or pass --yes; nothing was made", q, err)
		}
		if !ok {
			return orgcli.ErrNotConfirmed
		}
	}
	return nil
}

// ownRelayAPI reports whether the machines API is a relay you run (nfltr
// login --relay), as fleetapi.New decides.
func ownRelayAPI(getenv func(string) string) bool {
	c, err := fleetapi.New(getenv)
	return err == nil && c.OwnRelay
}
