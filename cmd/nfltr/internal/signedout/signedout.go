// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package signedout is the organisation of a computer that is signed out: its
// issuer's directory, moved aside whole by one rename, where nothing of nfltr
// reads it, until its owner signs in again and the same rename brings it back
// (spec/identity/SignOut.tla). Nothing in it is opened, changed or removed.
package signedout

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// noteFile is what the sign-out writes down in the directory it moves.
const noteFile = "signed-out.json"

// Note is what the next sign-in needs to know. No secret is in it.
type Note struct {
	Account string    `json:"account"` // whose the session was, as the relay names it ("": it did not say)
	Relay   string    `json:"relay"`   // the relay it was at
	Machine string    `json:"machine"` // this computer's name there, free again ("": it was not revoked)
	Service bool      `json:"service"` // nfltr ran as its service
	UpFile  string    `json:"up_file"` // the file the service ran
	Time    time.Time `json:"time"`
}

// Kept is the organisation that is signed out here.
type Kept struct {
	Note
	OrgID      string
	Name       string    // its name, or its id where it has none
	IssuerEnds time.Time // its issuer's certificate; past it the root renews it
}

// Dir is where the organisation of config directory cfg lies while it is
// signed out.
func Dir(cfg string) string { return orgissuer.Dir(cfg) + ".signed-out" }

// Read is the organisation signed out in config directory cfg (nil: none).
// One that cannot be read is an error, never none.
func Read(cfg string) (*Kept, error) {
	dir := Dir(cfg)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	lines, err := logLines(dir)
	if err != nil {
		return nil, fmt.Errorf("the organisation signed out in %s: %w", dir, err)
	}
	p, err := orgpki.ReadPins(lines)
	if err != nil {
		return nil, fmt.Errorf("the organisation signed out in %s: %w", dir, err)
	}
	k := &Kept{OrgID: p.OrgID, Name: termtext.Safe(orgid.ShortName(p.Root)), IssuerEnds: p.Issuer.NotAfter}
	if b, err := os.ReadFile(filepath.Join(dir, noteFile)); err == nil { // #nosec G304 -- this package's own file
		_ = json.Unmarshal(b, &k.Note) // lost: the relay's organisation id alone says whose it is
	}
	return k, nil
}

func logLines(dir string) (lines [][]byte, err error) {
	f, err := os.Open(filepath.Join(dir, orgissuer.LogFile)) // #nosec G304 -- the issuer's own log
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	s.Buffer(nil, 16<<20)
	for s.Scan() {
		if len(s.Bytes()) > 0 {
			lines = append(lines, slices.Clone(s.Bytes()))
		}
	}
	return lines, s.Err()
}

// Refuse is why no other organisation is made, joined or taken over in config
// directory cfg, and no command of one runs (nil: none is signed out there).
func Refuse(cfg string) error {
	k, err := Read(cfg)
	switch {
	case err != nil:
		return fmt.Errorf("%w; it is left as it is, and nothing was changed", err)
	case k == nil:
		return nil
	}
	return fmt.Errorf("this computer is signed out, and organisation %s%s stays on it: run nfltr login to sign in again and go on with it; nothing was changed", k.Name, k.of())
}

// of is " of ACCOUNT", when the account is known.
func (k *Kept) of() string {
	if k.Account == "" {
		return ""
	}
	return " of " + termtext.Safe(k.Account)
}

// SomebodyElse is why a session of account does not take the organisation, and
// the ways out.
func (k *Kept) SomebodyElse(account string) error {
	who, owner := "", "its owner"
	if account != "" {
		who = " as " + termtext.Safe(account)
	}
	if k.Account != "" {
		owner = termtext.Safe(k.Account)
	}
	how := "nfltr login"
	if strings.HasPrefix(k.Account, "m-") { // a relay of one's own: an account is its first machine
		how = "nfltr login --code-file with a code that the relay makes: nfltr relay machines code --data-dir <dir> --name " + cmp.Or(termtext.Safe(k.Machine), "NAME") + " --account " + owner
	}
	return fmt.Errorf("you signed in%s, but organisation %s%s is signed out on this computer, and it is not yours: you are signed out again and it is as it was. Sign in as %s (%s) to go on with it, and then nfltr org move takes it to another computer; or sign in as yourself from another user account of this computer",
		who, k.Name, k.of(), owner, how)
}

// api is the relay as this computer's machine (fleetapi.Client).
type api interface {
	Do(method, path string, body, out any) error
}

// accountPath is the relay's word on whose a session is and which
// organisation its account holds (the relay's accountswire.OrgBindPath).
const accountPath = "/api/v1/dashboard/machines/org"

// Account asks relay whose this computer's session is, and which organisation
// that account holds ("": none). A machine that is linked to no person of it
// is not told (403).
func Account(relay api) (account, org string, err error) {
	var a struct {
		Account string `json:"account"`
		OrgID   string `json:"org_id"`
	}
	err = relay.Do(http.MethodGet, accountPath, nil, &a)
	return a.Account, a.OrgID, err
}

// Owns asks relay (host) whether this computer's new session is of the account
// that the organisation was signed out of, and whose it is ("": it does not
// say). An error: the relay did not say, and nothing may be decided.
func (k *Kept) Owns(relay api, host string) (account string, mine bool, err error) {
	account, org, err := Account(relay)
	st, _ := errors.AsType[fleetapi.StatusError](err)
	switch {
	case st.Status == http.StatusForbidden:
		// The account has an organisation, and tells no new machine which.
		mine, err = k.boundThere(relay)
		return "", mine, err
	case st.Status == http.StatusNotFound && host == k.Relay:
		return "", true, nil // a relay of one's own with no accounts: whoever it enrols is its one owner's
	case err != nil:
		return "", false, err
	case org != "":
		return account, org == k.OrgID, nil
	}
	return account, account != "" && account == k.Account && host == k.Relay, nil
}

// boundThere asks relay to link this computer to the organisation with no
// certificate, which it refuses for the first thing that is wrong: that the
// organisation is another account's, or else that there is no certificate. So
// nothing changes there, and nothing of the organisation signs anything. The
// relay's words are its orgpeople.Link's (TestJourneySignOutAndInAgain).
func (k *Kept) boundThere(relay api) (bool, error) {
	err := relay.Do(http.MethodPost, accountPath+"/person", map[string]any{"org": map[string]any{"org_id": k.OrgID}}, nil)
	st, _ := errors.AsType[fleetapi.StatusError](err)
	switch {
	case st.Status == http.StatusForbidden && strings.Contains(err.Error(), "the organisation certificate: "):
		return true, nil
	case st.Status == http.StatusForbidden && (strings.Contains(err.Error(), "bound to another account") || strings.Contains(err.Error(), "no_org:")):
		return false, nil
	case err == nil:
		err = errors.New("the relay linked a computer with no certificate")
	}
	return false, err
}

// ServesIssuer: config directory cfg holds its organisation's live issuer (a
// moved one is a tombstone: not live). One that it cannot read is one.
func ServesIssuer(cfg string) bool {
	org := orgissuer.Dir(cfg)
	if !orgissuer.Exists(org) {
		return false
	}
	s, err := orgissuer.Lock(org)
	if err != nil {
		return true
	}
	defer s.Unlock()
	_, err = s.Open()
	return !errors.Is(err, orgpki.ErrMoved)
}

// Others are the people, and the machines of the owner's, besides this
// computer, in the organisation of config directory cfg: whom a sign-out
// leaves alone meanwhile. A machine whose certificate ran out is one: it comes
// back by itself within orgpki.RenewGrace.
func Others(cfg string, now time.Time) ([]string, error) {
	org := orgissuer.Dir(cfg)
	lines, err := logLines(org)
	if err != nil {
		return nil, err
	}
	entries, _, err := orgpki.VerifyLog(lines)
	if err != nil {
		return nil, err
	}
	pins, err := orgpki.ReadPins(lines)
	if err != nil {
		return nil, err
	}
	owner, self := orgpki.OwnerPerson(pins.OrgID), ""
	if m, err := orgmachine.Open(orgmachine.Dir(cfg)); err == nil {
		if c, _ := m.Current(); c != nil {
			self = c.Subject.CommonName
		}
	}
	return othersIn(entries, owner, self, now), nil
}

func othersIn(entries []orgpki.Entry, owner, self string, now time.Time) []string {
	type held struct {
		person string
		until  time.Time
	}
	machines := map[string]held{}
	for _, e := range entries {
		switch {
		case e.Act == orgpki.ActRevoked && e.Person != "":
			for n, m := range machines {
				if m.person == e.Person {
					delete(machines, n)
				}
			}
		case e.Act == orgpki.ActRevoked:
			delete(machines, e.Name)
		case e.Act == orgpki.ActIssued, e.Act == orgpki.ActAdopted:
			machines[e.Name] = held{e.Person, e.NotAfter}
		case e.Act == orgpki.ActRenewed, e.Act == orgpki.ActRebound:
			machines[e.Name] = held{machines[e.Name].person, e.NotAfter}
		}
	}
	var out []string
	for n, m := range machines {
		if n == self || !orgpki.Renews(m.until, now) {
			continue
		}
		who := termtext.Safe(n)
		if m.person != "" && m.person != owner {
			who = termtext.Safe(m.person)
		}
		out = append(out, who)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// ErrServing: a process that Keep may not stop has the organisation's keys
// open.
var ErrServing = orgenrol.ErrServing

// Keep signs the organisation of config directory cfg out: it waits until ctx
// ends for the process that serves it to stop, and moves its directory aside
// under the locks every act takes, so that no process has it open and none
// begins to. The rename is the one step: before it all is as it was, from it on
// the computer is signed out.
func Keep(ctx context.Context, cfg string, n Note) error {
	org, dir := orgissuer.Dir(cfg), Dir(cfg)
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s is there already: it is never replaced", dir)
	}
	free, err := orgenrol.HoldServeLock(ctx, org)
	if err != nil {
		return err
	}
	defer func() { free() }()
	s, err := orgissuer.LockExisting(org)
	if err != nil {
		return err
	}
	unlock := s.Unlock
	defer func() { unlock() }()
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(filepath.Join(org, noteFile), b, 0o600); err != nil {
		return err
	}
	teststep.Here("logout/keep")
	if runtime.GOOS == "windows" { // it renames no directory with an open file: a process that comes between has one, and the rename fails
		unlock()
		free()
		unlock, free = func() {}, func() {}
	}
	return atomicfile.Rename(org, dir)
}

// Resume brings the organisation back that Keep moved aside in cfg.
func Resume(cfg string) error {
	org := orgissuer.Dir(cfg)
	if _, err := os.Lstat(org); err == nil {
		if _, err := os.Stat(filepath.Join(orgmachine.Dir(cfg), orgmachine.CertFile)); err == nil || orgissuer.Exists(org) {
			return fmt.Errorf("%s holds an organisation too, and neither is put over the other: it is signed out in %s", org, Dir(cfg))
		}
		// What a program left there with no organisation: out of the way.
		if err := os.Rename(org, fmt.Sprintf("%s.left-%d", org, time.Now().UnixNano())); err != nil {
			return err
		}
	}
	teststep.Here("login/resume")
	if err := atomicfile.Rename(Dir(cfg), org); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(org, noteFile)) // left: the next sign-out writes its own
	return nil
}
