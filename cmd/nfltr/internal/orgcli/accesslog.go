// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr access log and nfltr org audit-sink: the organisation's audit per
// session. Each serving machine signs a
// numbered line at every organisation session's open and close and ships
// them, sealed to the issuer, through the relay; the issuer keeps what
// verifies (relay org orgenrol ReadAudit). Both commands run on the
// issuer's machine. Metadata only: who, which service, what admitted it,
// when, how long, the bytes, or who was refused and why; never content.

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/relay/client/orgaudit"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
)

// auditFilter is what nfltr access log's flags keep.
type auditFilter struct {
	service, person, machine string
	since, until             time.Time
}

// keeps: s matches every filter set; a session matches a time window it
// overlaps (open before until, not closed before since), a refusal one it
// falls in.
func (f auditFilter) keeps(s orgenrol.AuditSession) bool {
	o := s.Open
	switch {
	case !f.since.IsZero() && o.Kind == orgaudit.KindRefused && o.Opened.Before(f.since):
	case f.service != "" && o.Service != f.service:
	case f.person != "" && o.Who.Person != f.person:
	case f.machine != "" && s.Machine != f.machine && o.Who.Name != f.machine:
	case !f.until.IsZero() && o.Opened.After(f.until):
	case !f.since.IsZero() && s.Close != nil && s.Close.Closed.Before(f.since):
	default:
		return true
	}
	return false
}

// parseWhen is an RFC 3339 time, or a length of time back from now (24h, 2d).
func parseWhen(v string, now time.Time) (time.Time, error) {
	if v == "" {
		return time.Time{}, nil
	}
	if d, err := cliutil.Length(v); err == nil {
		return now.Add(-d), nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, usageError{fmt.Errorf("%q: an RFC 3339 time, or how far back: 90m, 24h, 2d or 1w", v)}
	}
	return t, nil
}

// errAuditFindings: the audit is not whole; its findings are printed.
var errAuditFindings = errors.New("the audit has findings (above): a record lost, altered or held back, or a machine silent")

func cmdAccessLog(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr access log", flag.ContinueOnError)
	service := fs.String("service", "", "only sessions of this service")
	person := fs.String("person", "", "only sessions of this person (an e-mail address)")
	machine := fs.String("machine", "", "only sessions served by, or opened from, this machine")
	since := fs.String("since", "", "only sessions open at or after this time (RFC 3339, or a duration back: 24h, 2d)")
	until := fs.String("until", "", "only sessions opened at or before this time (RFC 3339, or a duration back)")
	asJSON := fs.Bool("json", false, "print the sessions and the findings as JSON")
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{errors.New("usage: nfltr access log [--service S] [--person P] [--machine M] [--since T] [--until T] [--json]")}
	}
	if !orgissuer.Exists(e.dir) {
		return errors.New("no organisation issuer on this machine: nfltr access log runs on the issuer's machine (nfltr up)")
	}
	now := e.now()
	f := auditFilter{service: *service, person: *person, machine: *machine}
	var err error
	if f.since, err = parseWhen(*since, now); err != nil {
		return err
	}
	if f.until, err = parseWhen(*until, now); err != nil {
		return err
	}
	v, err := orgenrol.ReadAudit(e.dir, now)
	if err != nil {
		return err
	}
	kept := orgenrol.AuditView{Sessions: []orgenrol.AuditSession{}, Findings: v.Findings}
	for _, s := range v.Sessions {
		if f.keeps(s) {
			kept.Sessions = append(kept.Sessions, s)
		}
	}
	if *asJSON {
		if kept.Findings == nil {
			kept.Findings = []orgaudit.Finding{}
		}
		b, err := json.MarshalIndent(kept, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "%s\n", b)
	} else {
		names, _ := vendorNames(e.dir) // an unreadable file names nobody: the ids stay
		for _, s := range kept.Sessions {
			fmt.Fprintln(e.stdout, termtext.Long(sessionLine(s, names))) // the serving machine wrote it
		}
		if len(kept.Findings) > 0 {
			fmt.Fprintln(e.stdout, "findings:")
			for _, fd := range kept.Findings {
				fmt.Fprintf(e.stdout, "  %s\n", termtext.Long(fd.String()))
			}
		}
	}
	if len(kept.Findings) > 0 {
		return errAuditFindings
	}
	return nil
}

// sessionLine is one session in words: when, where, who, by what, how
// long, the bytes and its end; a refusal's: when, where, who and why.
func sessionLine(s orgenrol.AuditSession, names map[string]vendorName) string {
	o := s.Open
	who := o.Who.Name
	if o.Who.Person != "" {
		who = o.Who.Person + " (" + o.Who.Name + ")"
	}
	if len(o.Who.Groups) > 0 {
		who += " groups " + strings.Join(o.Who.Groups, ",")
	}
	end := "open"
	switch c := s.Close; {
	case o.Kind == orgaudit.KindRefused: // no session: who was refused, why
		end = "refused: " + o.Reason
		if o.Repeats > 0 {
			end += fmt.Sprintf(" (%d more since the line before)", o.Repeats)
		}
	case c != nil && c.Reason == orgaudit.ReasonLost: // closed by the machine's next process: no counts known
		end = fmt.Sprintf("lost after %s (the serving process ended without closing it)", time.Duration(c.MS)*time.Millisecond)
	case c != nil && c.Reason == orgaudit.ReasonCut:
		end = fmt.Sprintf("%s in %d out %d cut %s (its client went without an end: stopped, or its connection lost)", time.Duration(c.MS)*time.Millisecond, c.In, c.Out, c.Path)
	case c != nil:
		end = fmt.Sprintf("%s in %d out %d %s %s", (time.Duration(c.MS) * time.Millisecond).String(), c.In, c.Out, c.Reason, c.Path)
	}
	if o.Kind == orgaudit.KindRefused {
		return fmt.Sprintf("%s  %s/%s  %s  %s", o.Opened.UTC().Format(time.RFC3339), s.Machine, o.Service, who, end)
	}
	return fmt.Sprintf("%s  %s/%s  %s  by %s  %s", o.Opened.UTC().Format(time.RFC3339), s.Machine, o.Service, who, byVendorName(o.By, names), end)
}

// byVendorName is a session's authority by, a grant to another organisation
// said with this machine's name for that organisation when it has one, as
// the request and the grant were (asker): "for <log id> (<id>)" becomes
// "for Acme support (your name for organisation <id>)". The record itself,
// and --json, keep the ids.
func byVendorName(by string, names map[string]vendorName) string {
	head, whose, ok := strings.Cut(by, " for ")
	if !ok || !strings.HasPrefix(head, "grant ") {
		return by
	}
	vorg, vid, _ := strings.Cut(whose, " ")
	if n, ok := names[vorg]; ok && vid == "("+n.ID+")" {
		return fmt.Sprintf("%s for %s (your name for organisation %s)", head, n.Name, n.ID)
	}
	return by
}

// cmdAuditSink is nfltr org audit-sink: where the issuer exports the
// sessions it takes (config key audit.sink), as JSON lines.
func cmdAuditSink(args []string, e env) error {
	const use = "usage: nfltr org audit-sink [set <file|https-url> | off]"
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		fmt.Fprintln(e.stdout, use+"\n\nwhere the issuer (nfltr up) exports the sessions it takes (nfltr access log), as JSON lines:\nappended to a file, or POSTed to an https URL; no argument shows it, off stops it")
		return nil
	}
	if !orgissuer.Exists(e.dir) {
		return orgissuer.ErrNoOrganisation
	}
	switch {
	case len(args) == 0:
		sink, err := orgenrol.AuditSink(e.dir)
		if err != nil {
			return err
		}
		if sink == "" {
			sink = "none (nfltr org audit-sink set <file|https-url>)"
		}
		fmt.Fprintf(e.stdout, "audit.sink %s\n", sink)
		return nil
	case len(args) == 1 && args[0] == "off":
		if err := orgenrol.SetAuditSink(e.dir, ""); err != nil {
			return err
		}
		fmt.Fprintln(e.stdout, "audit.sink none: the issuer keeps the sessions (nfltr access log) and exports them nowhere")
		return nil
	case len(args) == 2 && args[0] == "set":
		sink := args[1]
		if !strings.Contains(sink, "://") {
			abs, err := filepath.Abs(sink)
			if err != nil {
				return err
			}
			sink = abs
		}
		if err := orgenrol.SetAuditSink(e.dir, sink); err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "audit.sink %s: the issuer (nfltr up) exports every session line to it as JSON lines, from the first\n", sink)
		return nil
	}
	return usageError{errors.New(use)}
}
