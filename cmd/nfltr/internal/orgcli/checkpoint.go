// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// The member log's checkpoint: nfltr org
// init signs the first, and makes the machine it runs on an admin of the
// log, whose daemon (relay orgenrol's keeper) renews it from 3 days.

import (
	"crypto"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// firstCheckpoint is the root's checkpoint of the member log members and of
// its newest lists, newest, at now.
func firstCheckpoint(root crypto.Signer, members [][]byte, newest orglog.Numbers, now time.Time) ([]byte, error) {
	l, err := orgpki.PinMemberLog(root.Public(), members)
	if err != nil {
		return nil, err
	}
	return orglog.SignCheckpoint(root, orglog.NewCheckpoint(l, nil, newest, now))
}

// ownNewest is the newest numbers of the root's lists this machine's own
// part in the organisation was shown (orgid.Verifier.Newest): the root
// signs its next lists above them, also when a restored copy or a relay
// says less. Zero on a machine that did not join.
func ownNewest(dir string) orglog.Numbers {
	m, err := orgmachine.Open(filepath.Join(dir, "machine"))
	if err != nil {
		return orglog.Numbers{}
	}
	return m.Verifier().Newest()
}

// noteRules has this machine know the rules sp its root signed, once the
// issuer took them, so the next checkpoint it signs names them whatever the
// relay shows it (relay spec/rootheld/RulesFloor.tla RootSign). Best effort:
// a machine that did not join signs no checkpoint, and one that has not
// renewed into a rotated root yet learns them from the status, as every
// admin machine does before it signs.
func noteRules(dir string, sp orgid.SignedPolicy) {
	if m, err := orgmachine.Open(filepath.Join(dir, "machine")); err == nil {
		_ = m.ShowRules(sp)
	}
}

// adminSelf has the root delegate this machine's organisation key as an
// admin of the member log (nfltr org init, once the machine joined): its
// daemon then renews the checkpoint with no prompt. A machine that did not
// join (no relay account) is no admin; nfltr org init says how it joins.
func adminSelf(root crypto.Signer, e env) error {
	m, err := orgmachine.Open(filepath.Join(e.dir, "machine"))
	if err != nil {
		return nil // not joined: joinSelf said so
	}
	cert, _ := m.Current()
	key, err := orglog.EncodeKey(cert.PublicKey)
	if err != nil {
		return err
	}
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return err
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		return err
	}
	org, prev, n, err := head(iss.MemberLog())
	if err != nil {
		return err
	}
	now := e.now()
	line, err := orgpki.SignLogEntry(root, org, prev, n, orglog.OpDelegate,
		orglog.Delegate{Key: key, Person: ownerPerson(iss.OrgID()), Machine: cert.Subject.CommonName}, now)
	if err != nil {
		return err
	}
	if _, err := iss.AppendLog(line, now); err != nil {
		return fmt.Errorf("the organisation is made and this machine joined, but it is no admin of the member log, so it renews no checkpoint: %w", err)
	}
	return nil
}

// checkpointStatus is nfltr org status's lines of the member log's
// checkpoint the issuer carries (cp; nil: none) at now, beside force, the
// numbers of the root's lists in force; its warning and
// its problems (transportcli.CheckpointExpiry: a warning from 3 days old,
// when no admin machine renewed it, a problem from 3 days before it
// lapses; checkpointNumbers), or none held.
func checkpointStatus(w io.Writer, cp []byte, force orglog.Numbers, now time.Time) (string, []error) {
	if cp == nil {
		fmt.Fprintln(w, "checkpoint: none (machines admit no one until an admin machine's nfltr daemon signs one)")
		return "", []error{errors.New("the issuer carries no checkpoint of the member log: every machine admits no one")}
	}
	c, err := orglog.ParseCheckpoint(cp)
	if err != nil {
		fmt.Fprintf(w, "checkpoint: %v\n", err)
		return "", []error{err}
	}
	at, until := c.Time().UTC(), c.Until().UTC()
	fmt.Fprintf(w, "checkpoint signed %s (%s ago), lapses %s (%s; an admin machine's nfltr daemon renews it from 3 days)\n",
		at.Format(time.RFC3339), now.Sub(at).Truncate(time.Minute), until.Format(time.RFC3339), left(until, now))
	line, ahead := checkpointNumbers(c.Numbers, force, until)
	fmt.Fprintln(w, line)
	var problems []error
	if ahead != nil {
		problems = append(problems, ahead)
	}
	warning, err := transportcli.CheckpointExpiry(at, until, now)
	if err != nil {
		problems = append(problems, err)
	}
	return warning, problems
}

// checkpointNumbers is nfltr org status's line of the numbers a checkpoint
// lapsing at until names, beside those in force: an older one named says
// how long a relay or an issuer that lies can keep a machine on the older
// list (the limit that remains); a newer one is a problem, since every
// machine refuses the list in force.
func checkpointNumbers(named, force orglog.Numbers, until time.Time) (string, error) {
	line := "checkpoint names " + numbers(named)
	switch {
	case named.Rules > force.Rules || named.Version > force.Version:
		return line + "; in force here: " + numbers(force), fmt.Errorf("the checkpoint names %s, and only %s are in force here: every machine refuses the older ones. The issuer runs from an old copy, or an admin's key signed a false number (nfltr people list names the admins; remove one whose key is not in its hands). Next, on the root's machine: any nfltr access allow or remove signs the rules above that number, and nfltr org delegate the version the relay renews machines by", numbers(named), numbers(force))
	case named != force:
		return line + "; in force: " + numbers(force) + ". The next checkpoint names those; until a machine has it, at most until " + until.Format(time.RFC3339) + ", a relay or an issuer that lies can keep that machine on the older ones", nil
	}
	return line + ", the ones in force", nil
}

func numbers(n orglog.Numbers) string {
	if n.Version == 0 {
		return fmt.Sprintf("access rules %d", n.Rules)
	}
	return fmt.Sprintf("access rules %d and version %d of rules and members", n.Rules, n.Version)
}

// inForce is the numbers of the root's lists in force on the issuer's
// machine: the rules its issuer carries, and the version it gave the relay
// last.
func inForce(iss *orgpki.Issuer, version string) (orglog.Numbers, error) {
	p, err := iss.Policy()
	if err != nil {
		return orglog.Numbers{}, err
	}
	n, err := lastVersion(version)
	return orglog.Numbers{Rules: p.Number, Version: n}, err
}

// adminRemove signs, with this machine's key when it is an admin of the
// member log (nfltr org init makes the issuer's machine one), a
// machine-remove of every live key the log names name by, and appends it
// in iss (its directory's lock held): a revoke the checkpoint then bounds
// with the issuer and the relay both compromised (section 14). removed is
// false, with no error, when there is no log, this machine is no admin,
// or the log names no such machine.
func adminRemove(iss *orgpki.Issuer, dir, name string, now time.Time) (removed bool, err error) {
	st := iss.MemberLogState()
	if st == nil {
		return false, nil
	}
	m, err := orgmachine.Open(filepath.Join(dir, "machine"))
	if err != nil {
		return false, nil
	}
	cert, key := m.Current()
	id, err := orglog.KeyID(cert.PublicKey)
	if err != nil {
		return false, err
	}
	if _, admin := st.Admins[id]; !admin {
		return false, nil
	}
	for k, lm := range st.Machines {
		if lm.Machine != name {
			continue
		}
		org, prev, n, err := head(iss.MemberLog())
		if err != nil {
			return removed, err
		}
		line, err := orgpki.SignLogEntry(key, org, prev, n, orglog.OpMachineRemove, orglog.MachineRemove{Key: k}, now)
		if err != nil {
			return removed, err
		}
		if _, err := iss.AppendLog(line, now); err != nil {
			return removed, err
		}
		removed = true
	}
	return removed, nil
}
