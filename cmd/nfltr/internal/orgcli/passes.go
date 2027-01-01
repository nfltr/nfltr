// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr access pass, take and revoke of a pass: access that whoever has it
// hands on. The machine that gives signs a
// step with its own key and prints it as a line (orgid GivePass); the
// machine it names keeps it (TakePass) and its sessions present it; the
// serving machine alone decides (orgid pass.go). With a command after --, the
// step is for a key made for that one run, which stays in this process
// (RunPass), and the command gets a port of this machine. These commands
// read the organisation's newest log and rules, ask orgid, and say what
// came of it.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// commandExit is the exit status of the command that access pass ran.
type commandExit int

func (c commandExit) Error() string { return fmt.Sprintf("the command exited %d", int(c)) }

func cmdAccessPass(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr access pass", flag.ContinueOnError)
	dur := fs.Duration("for", 0, "how long it lasts, as 4h or 2d (default 2h, or less when your own access ends before; at most 168h, for a command 24h)")
	until := fs.String("until", "", "or until when, in this machine's time: 18:00, fri (18:00 that day), 2026-01-31, '2026-01-31 09:00' or RFC 3339")
	more := fs.Int("more", 0, "how many more `times` its holder may pass it on")
	name := fs.String("name", "", "with a command: its `name` in the audit (default: the command's own)")
	org := fs.String("org", "", "pass on access that another organisation, `ID`, passed to this machine: TO is a colleague of your own organisation")
	code := fs.String("code", "", "with another organisation's key: the `code` its person read to you by phone, in place of the question on the terminal")
	wait := fs.Duration("wait", orgenrol.AnswerWait, "with another organisation's key: how long to wait for your issuer (nfltr up) to list the pass")
	var command []string
	run := slices.Index(args, "--")
	if run >= 0 {
		args, command = args[:run], args[run+1:]
	}
	pos, err := parseArgs(fs, args, e)
	if errors.Is(err, flag.ErrHelp) {
		return err
	}
	if err != nil {
		return usageError{err}
	}
	outside := run < 0 && len(pos) > 1 && strings.HasPrefix(pos[1], orgid.KeyLinePrefix)
	if outside { // a mail program may have broken the line
		pos = []string{pos[0], strings.Join(pos[1:], "")}
	}
	want := 2
	if run >= 0 {
		want = 1
	}
	if len(pos) != want || run >= 0 && len(command) == 0 {
		return usageError{errors.New("usage: nfltr access pass MACHINE/SERVICE TO [--for 2h | --until fri] [--more N], TO a member machine or the line that nfltr access key prints in another organisation, or for one command: nfltr access pass MACHINE/SERVICE [--for 2h] -- COMMAND [ARG...]")}
	}
	target, err := svcname.Parse(pos[0])
	if err != nil {
		return usageError{err}
	}
	if *dur < 0 || *dur > 0 && *until != "" {
		return usageError{errors.New("say how long with --for, a time from now such as 2h, or until when with --until: one of them")}
	}
	ask := orgid.PassAsk{Service: target.Service, Machine: target.Where, For: *dur, More: *more}
	now := e.now()
	if *until != "" {
		if ask.Until, err = parseUntil(*until, now.Local()); err != nil {
			return usageError{err}
		}
	}
	if run >= 0 {
		if *code != "" {
			return usageError{errors.New("--code is of another organisation's key, and a command has none: leave it out")}
		}
		return passToCommand(e, ask, *org, *name, command)
	}
	if *name != "" {
		return usageError{errors.New("--name is a command's: give the command after --")}
	}
	if *code != "" && !outside {
		return usageError{errors.New("--code is of another organisation's key: give the line that nfltr access key prints there")}
	}
	ask.To = pos[1]
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	v, err := passMember(ctx, e)
	if err != nil {
		return err
	}
	if *org != v.pins.OrgID {
		ask.Org = *org
	}
	if outside {
		if ask.Org != "" {
			return errors.New("access that another organisation passed to you goes to your own colleagues only: name their machine (nfltr machines lists them), or have the other organisation pass it to that key itself")
		}
		return passOutside(e, v, ask, pos[1], *code, now, *wait)
	}
	if ask.Org != "" { // its newest list, which names a pass that was ended
		if _, err := transportcli.TakeCustomer(ctx, v.id, transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember), ask.Org, v.dir); err != nil {
			return fmt.Errorf("organisation %s: %w", claim(ask.Org), err)
		}
	}
	line, p, err := v.id.GivePass(ask, now)
	if err != nil && ask.Org == "" {
		if hint := passedHere(v, target.String(), now); hint != "" {
			return fmt.Errorf("%w%s", err, hint)
		}
	}
	if err != nil {
		return err
	}
	on := "It cannot pass it on."
	if p.More > 0 {
		on = "It may pass it on " + times(p.More) + "."
	}
	fmt.Fprintf(e.stdout, "%s may use %s until %s. %s\nSend %s this line; it works on %s only, and shows its reader who may use what:\n  nfltr access take %s\nEnd it: nfltr access revoke %s\n",
		p.To, placeOf(p), passEnd(p.Until, now), on, p.For, p.To, line, p.ID)
	return nil
}

// passMember is readMember with the rules of the status it read taken, by
// which orgid judges what this machine may pass on.
func passMember(ctx context.Context, e env) (memberView, error) {
	v, err := readMember(ctx, e)
	if err != nil {
		return memberView{}, err
	}
	if _, err := v.id.TakeStatus(v.raw, e.now()); err != nil {
		return memberView{}, err
	}
	return v, nil
}

func cmdAccessTake(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr access take", flag.ContinueOnError)
	pos, err := parseArgs(fs, args, e)
	if errors.Is(err, flag.ErrHelp) {
		return err
	}
	if err != nil {
		return usageError{err}
	}
	if len(pos) == 0 {
		return usageError{errors.New("usage: nfltr access take LINE (the line that nfltr access pass printed)")}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	v, err := passMember(ctx, e)
	if err != nil {
		return err
	}
	now := e.now()
	line := strings.Join(pos, "") // a mail program may have broken it
	raw, err := orgid.ReadPassLine(line)
	if err != nil {
		return err
	}
	if org := orgid.PassOrg(raw); org != "" && org != v.pins.OrgID {
		return takeOutside(ctx, e, v, org, line)
	}
	p, ruled, err := v.id.TakePass(line, now)
	if err != nil {
		return err
	}
	if ruled {
		fmt.Fprintf(e.stdout, "You may use %s already, by a rule of your organisation: this pass adds nothing, and was not kept.\n", p.Target())
		return nil
	}
	fmt.Fprintf(e.stdout, "%s lets you use %s until %s.\nTry it: %s\n", p.By, placeOf(p), passEnd(p.Until, now), tryIt(p))
	if p.More > 0 {
		fmt.Fprintf(e.stdout, "You may pass it on %s: nfltr access pass %s MACHINE\n", times(p.More), p.Target())
	}
	return nil
}

// tryIt is a command that uses p's service.
func tryIt(p orgid.Pass) string {
	if p.Org != "" {
		return passCommand(p)
	}
	if p.Service == "ssh" {
		return "nfltr ssh " + p.Target()
	}
	return "nfltr pipe " + p.Target()
}

// passToCommand runs argv with ask's service at a port of this machine, on
// a pass for this run alone, and ends the pass once it has ended. org is the
// organisation the caller named, "" when none.
func passToCommand(e env, ask orgid.PassAsk, org, name string, argv []string) error {
	path, err := exec.LookPath(argv[0]) // before anything is signed
	if err != nil {
		return usageError{fmt.Errorf("the command: %w", err)}
	}
	if name == "" {
		name = runNameOf(argv[0])
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	v, err := passMember(ctx, e)
	if err != nil {
		return err
	}
	if org != v.pins.OrgID {
		ask.Org = org // which RunPass refuses: never this organisation's own service of that name
	}
	now := e.now()
	run, p, err := v.id.RunPass(ask, name, now)
	if err != nil {
		return err
	}
	addr, closePort, err := lend(p.Target(), run, e.stderr)
	if err != nil {
		return errors.Join(err, endRun(e, v, p))
	}
	variable := portVariable(p)
	fmt.Fprintf(e.stderr, "%s may use %s at $%s until %s or until it ends.\n", name, p.Target(), variable, passEnd(p.Until, now))
	teststep.Here("access-pass/run")
	code, err := runCommand(e, path, argv, variable+"="+addr)
	closePort() // no session on the pass is left when its revoke goes out
	if end := endRun(e, v, p); end != nil {
		fmt.Fprintf(e.stderr, "nfltr access pass: %v\n", end)
	}
	if err != nil {
		return err
	}
	if code != 0 {
		return commandExit(code)
	}
	return nil
}

// lend serves target at a port of this machine on run's sessions
// (connectcli.Lend); tests stub it.
var lend = connectcli.Lend

// portVariable is the variable that holds p's address for its command:
// db-1/pg is $NFLTR_DB_1_PG.
func portVariable(p orgid.Pass) string {
	return "NFLTR_" + strings.ToUpper(strings.NewReplacer("-", "_", "/", "_").Replace(p.Target()))
}

// runNameOf is a command's name in the audit: its file's, in the letters
// such a name may have.
func runNameOf(command string) string {
	base := strings.ToLower(filepath.Base(command))
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, strings.TrimSuffix(base, ".exe"))
	name = strings.TrimLeft(name[:min(len(name), 32)], ".-_")
	if name == "" {
		return "command"
	}
	return name
}

// runCommand runs argv, found at path, with variable besides this process's
// environment and with its standard streams, and returns how it exited
// (128 and the signal that ended it). An interrupt at the terminal reaches
// it from there; a stop of this process is handed to it.
func runCommand(e env, path string, argv []string, variable string) (int, error) {
	cmd := exec.Command(path, argv[1:]...) // #nosec G204 -- the user's own command after --, no shell // nosemgrep: dangerous-exec-command -- same reason
	cmd.Args[0] = argv[0]
	cmd.Env = append(os.Environ(), variable)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = e.stdin, e.stdout, e.stderr
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	ended := make(chan struct{})
	defer close(ended)
	go func() {
		for {
			select {
			case s := <-sigs:
				if s != syscall.SIGINT {
					_ = cmd.Process.Signal(s)
				}
			case <-ended:
				return
			}
		}
	}()
	err := cmd.Wait()
	ee, ok := errors.AsType[*exec.ExitError](err)
	switch {
	case err == nil:
		return 0, nil
	case !ok:
		return 0, err
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal()), nil
	}
	return ee.ExitCode(), nil
}

// endRunWait bounds the revoke of a run's pass.
const endRunWait = 10 * time.Second

// endRun revokes the pass of a run that has ended. The key ends with this
// process, so nothing can use the pass after a revoke that did not go out;
// the revoke spares the serving machine from holding it open. It goes to this
// machine's revoke mailbox alone: the issuer's list is for a pass somebody
// may still hold a key to, and a line there costs every machine.
func endRun(e env, v memberView, p orgid.Pass) error {
	ctx, cancel := context.WithTimeout(context.Background(), endRunWait)
	defer cancel()
	for {
		_, _, err := v.id.RevokePass(ctx, p.ID, e.now(), v.publishRevokes)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the relay did not take the end of pass %s (%w): it ends by itself at %s, and its key is gone with this run", p.ID, err, passEnd(p.Until, e.now()))
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// publishRevokes puts rm in this machine's revoke mailbox.
func (v memberView) publishRevokes(ctx context.Context, rm orgid.RevokeMessage) error {
	cert, err := v.id.Certificate()
	if err != nil {
		return err
	}
	key, err := orglog.KeyID(cert.Leaf.PublicKey)
	if err != nil {
		return err
	}
	return orgenrol.PublishRevokes(ctx, v.mb, v.pins.OrgID, key, rm)
}

// revokePass ends the pass id: one this machine gave (its start is enough),
// or, on an admin's or the owner's machine, any other by its whole id.
func revokePass(e env, id string, wait time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), wait+30*time.Second)
	defer cancel()
	v, err := readMember(ctx, e)
	if err != nil {
		return err
	}
	now := e.now()
	p, forIssuer, err := v.id.RevokePass(ctx, id, now, v.publishRevokes)
	mb := transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember)
	switch {
	case errors.Is(err, orgid.ErrNoSuchPass):
		taken, terr := v.id.TakenPasses(now)
		if terr != nil {
			return terr
		}
		for _, q := range taken {
			if strings.HasPrefix(q.ID, id) {
				return fmt.Errorf("%s was given to this machine by %s: ask %s to end it, or leave it, it ends by itself at %s", q.ID, q.Giver(), q.Giver(), passEnd(q.Until, now))
			}
		}
		if !orgid.IsPassID(id) {
			return fmt.Errorf("this machine gave no pass that starts with %s (nfltr access lists them); an admin ends another person's by its whole name", id)
		}
		if _, err := v.send(ctx, e, orgpki.GrantAct{Act: orgpki.GrantRevoke, ID: id}, wait); errors.Is(err, orgenrol.ErrIssuerRefused) && strings.Contains(err.Error(), "revoked already") {
			fmt.Fprintf(e.stdout, "%s is revoked already: nothing to do\n", id)
			return nil
		} else if err != nil {
			return fmt.Errorf("%w; this machine did not give %s, so only an admin or the owner can end it from here", err, id)
		}
		fmt.Fprintf(e.stdout, "%s is ended: the issuer lists it, and serving machines end its sessions when they read that list, within 30 seconds while they are online.\n", id)
		return nil
	case err != nil && p.ID != "" && errors.As(err, new(*mailboxclient.Error)):
		return fmt.Errorf("the relay took no revoke for the serving machine (%w): this machine keeps it; run nfltr access revoke %s again once the relay answers", err, p.ID)
	case err != nil:
		return err
	case forIssuer == nil:
		fmt.Fprintf(e.stdout, "%s ended by itself at %s: nothing to do\n", p.ID, passEnd(p.Until, now))
		return nil
	case p.Org != "":
		return revokeOutside(ctx, e, v, p, *forIssuer, wait)
	}
	fmt.Fprintf(e.stdout, "%s is ended: %s may no longer use %s on it, nor anybody it was passed on to. %s ends the sessions when it reads this, at once while online.\n", p.ID, holderOf(e, p), p.Target(), p.Machine)
	teststep.Here("access-revoke/send")
	_, err = orgenrol.SendGrant(ctx, mb, v.pins.OrgID, *forIssuer, wait)
	switch {
	case err == nil || errors.Is(err, orgenrol.ErrIssuerRefused) && strings.Contains(err.Error(), "revoked already"):
		return nil
	case errors.Is(err, orgenrol.ErrIssuerRefused) && strings.Contains(err.Error(), "no such grant"):
		fmt.Fprintf(e.stderr, "The issuer's nfltr is from before v2.1.147 and does not list ended passes: a machine that the relay keeps this from learns it only from other machines, or when the pass ends at %s. Update nfltr on the issuer's machine: nfltr update\n", passEnd(p.Until, now))
		return nil
	}
	return fmt.Errorf("%w; the issuer did not take the end of %s, so its list, which a machine reads when this message does not reach it, lacks it: run nfltr access revoke %s again once the issuer runs (nfltr up on its machine)", err, p.ID, p.ID)
}

// passesOf are the passes this machine gave and took.
func passesOf(id *orgid.Identity, now time.Time) (given, taken []orgid.Pass, err error) {
	if given, err = id.GivenPasses(now); err == nil {
		taken, err = id.TakenPasses(now)
	}
	return given, taken, err
}

// listPasses is nfltr access with no command on a machine that has passes:
// from its own files, so it answers with no relay.
func listPasses(e env) error {
	id, err := orgid.Load(memberDir(e))
	if err != nil {
		return err
	}
	now := e.now()
	given, taken, err := passesOf(id, now)
	if err != nil {
		return err
	}
	if len(given)+len(taken) == 0 {
		fmt.Fprintln(e.stdout, "no passes, given or taken")
	}
	sayPasses(e, given, taken, now)
	fmt.Fprintln(e.stdout, "Requests and grants: nfltr access grants; every command: nfltr access help")
	return nil
}

// sayPasses writes one line a pass: who may use what until when, and how to
// end it.
func sayPasses(e env, given, taken []orgid.Pass, now time.Time) {
	w := e.stdout
	for _, p := range given {
		fmt.Fprintf(w, "you gave %s: %s may use %s %s\n", p.ID, holderOf(e, p), placeOf(p), passState(p, now, "end it: nfltr access revoke "+p.ID))
	}
	for _, p := range taken {
		fmt.Fprintf(w, "you took %s: %s lets you use %s %s\n", p.ID, p.Giver(), placeOf(p), passState(p, now, p.Giver()+" can end it before"))
	}
}

// holderOf is whom this machine gave p, as a line names them.
func holderOf(e env, p orgid.Pass) string {
	switch {
	case p.Run:
		return "the command " + p.For
	case p.VOrg != "" && p.Org == "":
		return outsider(e.dir, ":"+p.For, p.VOrg, "")
	}
	return p.For
}

// placeOf is p's service, with the organisation when it is another's.
func placeOf(p orgid.Pass) string {
	if p.Org != "" {
		return p.Target() + " of organisation " + p.Org
	}
	return p.Target()
}

// passState is until when p stands, with how it ends, or how it ended.
func passState(p orgid.Pass, now time.Time, end string) string {
	switch {
	case p.Revoked:
		return "no more: it was ended"
	case p.Over(now):
		return "no more: it ended at " + passEnd(p.Until, now)
	}
	more := ""
	if p.More > 0 {
		more = "and pass it on " + times(p.More) + " "
	}
	return more + "until " + passEnd(p.Until, now) + "; " + end
}

func times(n int) string {
	if n == 1 {
		return "once"
	}
	return fmt.Sprintf("up to %d times in a row", n)
}

// passEnd is a pass's end as a person of this machine reads it: the time
// alone when it is today.
func passEnd(t, now time.Time) string {
	t, now = t.Local(), now.Local()
	if t.Year() == now.Year() && t.YearDay() == now.YearDay() {
		return t.Format("15:04")
	}
	return t.Format("Mon 2 Jan 15:04")
}

// endOfDay is when a day given to --until ends for a person at work.
const endOfDay = 18

// parseUntil reads --until in now's time zone: a time of day (the next
// one), a day of the week or a date (18:00 on it), a date and a time, or
// RFC 3339.
func parseUntil(s string, now time.Time) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	loc := now.Location()
	if t, err := time.ParseInLocation("2006-01-02 15:04", s, loc); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation(time.DateOnly, s, loc); err == nil {
		return time.Date(t.Year(), t.Month(), t.Day(), endOfDay, 0, 0, 0, loc), nil
	}
	at := func(days, hour, minute int) time.Time {
		return time.Date(now.Year(), now.Month(), now.Day()+days, hour, minute, 0, 0, loc)
	}
	if t, err := time.Parse("15:04", s); err == nil {
		if today := at(0, t.Hour(), t.Minute()); today.After(now) {
			return today, nil
		}
		return at(1, t.Hour(), t.Minute()), nil
	}
	if day := strings.ToLower(s); len(day) >= 3 {
		for d := range 8 { // today again when its 18:00 is past
			t := at(d, endOfDay, 0)
			if strings.HasPrefix(strings.ToLower(t.Weekday().String()), day) && t.After(now) {
				return t, nil
			}
		}
	}
	return time.Time{}, fmt.Errorf("--until %q: want a time (18:00), a day (fri), a date (%s), '%s 09:00' or RFC 3339", s, now.Format(time.DateOnly), now.Format(time.DateOnly))
}
