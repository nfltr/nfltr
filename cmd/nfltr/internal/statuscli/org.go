// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package statuscli

import (
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agentsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/signedout"
	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// orgProblems is this machine's organisation certificate's problem, when
// it is enrolled in one (nfltr join).
func orgProblems(now time.Time) []machinecli.Problem {
	cfg := filepath.Dir(cliconfig.ConfigPath())
	if k, err := signedout.Read(cfg); err != nil {
		return []machinecli.Problem{{Problem: err.Error(), Fix: "restore that directory from a backup; nothing of nfltr changes it"}}
	} else if k != nil {
		return []machinecli.Problem{{Problem: "this computer is signed out, and its organisation " + k.Name + " with it: nobody reaches it and no machine of it is renewed", Fix: "nfltr login"}}
	}
	dir := orgmachine.Dir(cfg)
	if _, err := os.Stat(filepath.Join(dir, orgmachine.CertFile)); err != nil {
		return nil
	}
	m, err := orgmachine.Open(dir)
	if err != nil {
		return []machinecli.Problem{{Problem: "the organisation certificate does not load: " + err.Error(), Fix: "enrol this machine in its organisation again (nfltr join, docs/guides/org-enrolment.md Troubleshooting)"}}
	}
	var problems []machinecli.Problem
	cur, _ := m.Current()
	if p := orgProblem(cur.Subject.CommonName, cur.NotAfter, now, agentsvc.Installed()); p != nil {
		problems = append(problems, *p)
	}
	if der, err := os.ReadFile(filepath.Join(dir, orgmachine.CRLFile)); err == nil { // #nosec G304 -- this machine's own organisation directory, under its config path
		if crl, err := x509.ParseRevocationList(der); err == nil {
			if p := crlProblem(crl.ThisUpdate, crl.NextUpdate, now); p != nil {
				problems = append(problems, *p)
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, orgmachine.DelegationFile)); err == nil { // #nosec G304 -- this machine's own organisation directory
		if p := hostedProblem(b, now); p != nil {
			problems = append(problems, *p)
		}
	}
	return problems
}

// hostedProblem is the problem of the hosted issuer's version this
// machine took (b, orgmachine.DelegationFile, verified when it was taken), nil
// while it lasts: past its end the relay renews this machine's
// certificate no more, and only the root's machine brings it back.
func hostedProblem(b []byte, now time.Time) *machinecli.Problem {
	var sd orghosted.SignedDelegation
	var d orghosted.Delegation
	if json.Unmarshal(b, &sd) != nil || json.Unmarshal(sd.Body, &d) != nil {
		return nil
	}
	until := d.End
	if sd.Redate != nil {
		until = sd.Redate.End
	}
	if now.Before(until) {
		return nil
	}
	ended := "the relay's renewal of this machine's organisation certificate ended at " + until.UTC().Format(time.RFC3339) + ": while the organisation's root machine is off, the certificate is not renewed"
	if !now.Before(d.Horizon) {
		return &machinecli.Problem{Problem: ended + " (past the horizon the root signed)", Fix: "on the organisation's root machine: nfltr org delegate"}
	}
	return &machinecli.Problem{Problem: ended, Fix: "on the organisation's root machine: nfltr org delegate --redate (nfltr up there does it itself while it runs)"}
}

// crlWarnAge is relay orgid.CRLWarnAge:
// the issuer re-signs its CRL
// hourly and valid for a day, so a CRL this old means it stopped or does
// not reach this machine. Use orgmachine.Machine.CRLStale instead once
// the relay org module that has it is vendored.
const crlWarnAge = 2 * time.Hour

// crlProblem is the problem of this machine's organisation CRL, signed at
// this and valid until next, nil while it is younger than crlWarnAge
// (spec/enrol/CrlCarriers.tla Warn in the relay repository).
func crlProblem(this, next time.Time, now time.Time) *machinecli.Problem {
	if now.Sub(this) < crlWarnAge {
		return nil
	}
	fix := "on the organisation's issuer machine: nfltr daemon install (nfltr org status there says what is wrong); and check this machine reaches its relay"
	end := next.UTC().Format(time.RFC3339)
	if !now.Before(next) {
		return &machinecli.Problem{
			Problem: "the organisation's CRL lapsed at " + end + ": every organisation session to and from this machine is refused until a newer one arrives",
			Fix:     fix,
		}
	}
	return &machinecli.Problem{
		Problem: "the organisation's CRL was signed " + now.Sub(this).Round(time.Minute).String() + " ago (the issuer re-signs it hourly): sessions keep working until it lapses at " + end + ", then every organisation session is refused",
		Fix:     fix,
	}
}

// orgProblem is the problem of organisation certificate name ending at
// notAfter, nil while it is valid at now; service: nfltr daemon is
// installed here (it renews it).
func orgProblem(name string, notAfter, now time.Time, service bool) *machinecli.Problem {
	if now.Before(notAfter) {
		return nil
	}
	end, until := notAfter.UTC().Format(time.RFC3339), notAfter.Add(orgpki.RenewGrace).UTC().Format(time.RFC3339)
	if now.Before(notAfter.Add(orgpki.RenewGrace)) {
		return &machinecli.Problem{
			Problem: "the organisation certificate of " + name + " expired at " + end + ": end-to-end sessions to and from it are refused until it renews",
			Fix:     renewFix(service, until),
		}
	}
	return &machinecli.Problem{
		Problem: "the organisation certificate of " + name + " expired at " + end + ", more than the renewal grace ago: the issuer renews it no more",
		Fix:     "enrol it again: the organisation's owner makes a rebind token (nfltr org token --rebind " + name + " --machine-id <this machine's new relay machine id>) and this machine joins with it (nfltr org join); docs/guides/org-enrolment.md Troubleshooting",
	}
}

// renewFix is what renews an expired organisation certificate within the
// issuer's grace (until): the installed service, or installing it.
func renewFix(service bool, until string) string {
	renews := "it renews it by itself once the organisation's issuer answers, until " + until
	if service {
		return "nfltr daemon runs here: " + renews + "; its log says why not yet (org: ...; nfltr daemon status names the log)"
	}
	return agentsvc.NotInstalled + " (then " + renews + "; nfltr update first if this nfltr is older than the renewal grace)"
}
