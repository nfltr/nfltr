// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr join over an empty organisation of one: a first
// nfltr login makes an organisation whose only member is this machine;
// a later nfltr join with another organisation's code replaces it when
// it is still empty: this machine its only member, no other name, code,
// invite, request or grant issued (checked here, in the issuer this
// machine holds) and no other machine in its relay account or joined to
// it (checked by the relay, which releases the account's binding only
// then: DELETE OrgBindPath). Join asks one confirmation (or
// --replace-org), joins the new organisation beside the old one
// (org.joining) and only then swaps them, so the machine is in one
// organisation at every step; the old one (root, issuer, recovery key,
// relay credential) is moved aside, never deleted.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agentsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// joiningSuffix names the directory a replacing join enrols into, beside
// the organisation it replaces.
const joiningSuffix = ".joining"

// replacedDir is where the replaced organisation orgID of config
// directory cfgDir is kept.
func replacedDir(cfgDir, orgID string) string {
	return filepath.Join(cfgDir, "replaced-"+orgID)
}

// heldOrg is the organisation of org directory dir: its enrolment's, else
// its issuer's; "" for none.
func heldOrg(dir string) string {
	if m, err := orgmachine.Open(filepath.Join(dir, "machine")); err == nil {
		return m.OrgID()
	}
	if !orgissuer.Exists(dir) {
		return ""
	}
	s, err := orgissuer.Lock(dir)
	if err != nil {
		return ""
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		return ""
	}
	return iss.OrgID()
}

// soloBlockers is what makes the organisation of the issuer in dir more
// than this machine's own (self: this machine's name in it): every other
// name, open code, invite, person, request and grant. Empty: an
// organisation of one.
func soloBlockers(dir, self string, now time.Time) ([]string, error) {
	s, err := orgissuer.Lock(dir)
	if err != nil {
		return nil, err
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		return nil, err
	}
	ss, err := iss.SignedStatus(now)
	if err != nil {
		return nil, err
	}
	var st orgpki.Status
	if err := json.Unmarshal(ss.Body, &st); err != nil {
		return nil, err
	}
	var out []string
	for _, m := range st.Members {
		if m.Name != self {
			out = append(out, "machine "+m.Name+" was enrolled")
		}
	}
	for _, t := range st.Tokens {
		out = append(out, "an open code for machine "+t.Name)
	}
	for _, p := range st.People {
		out = append(out, "person "+p.Email+" is in it")
	}
	for _, i := range st.Invites {
		out = append(out, "an open invite for "+i.Person)
	}
	for _, r := range st.Requests {
		out = append(out, "an open request "+r.ID)
	}
	for _, g := range st.Grants {
		if orgid.IsPassID(g.Request) {
			out = append(out, "pass "+g.Request+" to "+claim(g.Who)+" of organisation "+g.VID)
			continue
		}
		out = append(out, "grant "+g.Serial+" to "+g.Who)
	}
	if st.Truncated {
		out = append(out, "more names than its status lists")
	}
	// The member log of an organisation of one is what nfltr org init
	// wrote: its start, the owner, this machine's code, its redeem and
	// its delegation. Any other entry (a code, a person, a removal) is
	// more.
	once := map[string]int{"genesis": 1, "person-add": 1, "code": 1, "redeem": 1, "delegate": 1}
	for _, l := range iss.MemberLog() {
		var en struct {
			Op string `json:"op"`
		}
		if err := json.Unmarshal(l, &en); err != nil {
			return nil, err
		}
		if once[en.Op]--; once[en.Op] < 0 {
			out = append(out, "a "+en.Op+" entry in its member log (a machine, person or code it issued)")
		}
	}
	return out, nil
}

// releaseOrg asks the relay to release this account's organisation held
// (DELETE OrgBindPath): the relay checks that no other machine is in the
// account or joined the organisation. A relay that does not know the
// request cannot check it, so it is refused too.
func releaseOrg(api relayAPI, held string) error {
	err := api.Do(http.MethodDelete, orgBindPath+"?org="+url.QueryEscape(held), nil, nil)
	if he, ok := errors.AsType[fleetapi.StatusError](err); ok && (he.Status == http.StatusNotFound || he.Status == http.StatusMethodNotAllowed) {
		return errors.New("your relay cannot check that the organisation is empty (it is older than this nfltr)")
	}
	return err
}

// errDeclined: the person said no at the replace confirmation.
var errDeclined = errors.New("not replaced: nothing was changed")

// prepareReplace is the first half of a join of organisation want on a
// machine that holds another, held: it refuses (nothing changed) unless
// held is an empty organisation of one whose root is here, the person
// confirms (or yes), and the relay released it; then it keeps this
// machine's relay credential in the replaced directory, which it
// returns. "" when the machine holds no other organisation. enrolAgain:
// the machine's relay account is not want's yet, so the code's relay
// enrolment (when it carries one) moves it there.
func prepareReplace(e env, want string, yes bool) (aside string, enrolAgain bool, err error) {
	held := heldOrg(e.dir)
	if held == "" || held == want {
		return "", false, nil
	}
	nothing := "nothing was changed"
	if !orgissuer.Exists(e.dir) {
		return "", false, fmt.Errorf("this machine is a member of organisation %s, whose root is on another machine: one organisation per machine. Its admin revokes it there (nfltr machines revoke <this machine>), then run this nfltr join again; %s", held, nothing)
	}
	self := ""
	if m, err := orgmachine.Open(filepath.Join(e.dir, "machine")); err == nil {
		c, _ := m.Current()
		self = c.Subject.CommonName
	}
	blockers, err := soloBlockers(e.dir, self, e.now())
	if err != nil {
		return "", false, fmt.Errorf("reading organisation %s: %w; %s", held, err, nothing)
	}
	if len(blockers) > 0 {
		return "", false, fmt.Errorf("this machine holds organisation %s, which is more than this machine (%s): joining another would lose it, so nfltr join refuses; %s. Join the other organisation from another machine, or keep this one", held, strings.Join(blockers, "; "), nothing)
	}
	if e.relay == nil {
		return "", false, fmt.Errorf("this machine is in no relay account: the relay must check that organisation %s is empty; %s", held, nothing)
	}
	api, err := e.relay()
	if err != nil {
		return "", false, fmt.Errorf("the relay must check that organisation %s is empty (%v); %s", held, err, nothing)
	}
	cur, err := accountOrg(api)
	if err != nil {
		return "", false, fmt.Errorf("the relay must check that organisation %s is empty (%v); %s", held, err, nothing)
	}
	if cur != want { // want: a rerun after the relay enrolment moved this machine
		if !yes {
			q := fmt.Sprintf("This machine is the only member of organisation %s, which nfltr login made. Joining %s replaces it: its root and recovery key are moved to %s (not deleted). Replace it? [y/N] ", held, want, replacedDir(filepath.Dir(e.dir), held))
			noTTY := fmt.Errorf("this machine holds organisation %s (an organisation of one); replacing it needs a yes at a terminal, or nfltr join --replace-org; %s", held, nothing)
			if e.confirm == nil {
				return "", false, noTTY
			}
			ok, err := e.confirm(q)
			if err != nil {
				return "", false, noTTY
			}
			if !ok {
				return "", false, errDeclined
			}
		}
		switch cur {
		case held:
			if err := releaseOrg(api, held); err != nil {
				return "", false, fmt.Errorf("the relay did not release organisation %s: %v; %s", held, err, nothing)
			}
		case "": // released by a run that stopped
		default:
			return "", false, fmt.Errorf("this machine's relay account holds organisation %s, not %s: %s", cur, held, nothing)
		}
	}
	aside = replacedDir(filepath.Dir(e.dir), held)
	if err := os.MkdirAll(aside, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory: owner only, it needs its search bit
		return "", false, err
	}
	if err := atomicfile.SyncDir(filepath.Dir(aside)); err != nil {
		return "", false, err
	}
	// The old relay credential, set aside whole and durably before the
	// join enrols a new one over it; a rerun checks a copy it finds.
	for _, f := range []string{machinecert.KeyFile, machinecert.CertFile} {
		dst := filepath.Join(aside, "relay-"+f)
		if _, err := os.Stat(dst); err == nil {
			if err := checkAside(dst, f); err != nil {
				return "", false, fmt.Errorf("the set-aside copy of this machine's old relay credential is damaged (%w): if %s is still the old one, remove %s and run nfltr join again; otherwise keep both for support. Nothing more was changed", err, filepath.Join(filepath.Dir(e.dir), f), dst)
			}
			continue
		}
		b, err := os.ReadFile(filepath.Join(filepath.Dir(e.dir), f)) // #nosec G304 -- this machine's relay files
		if err == nil {
			// Whole or not at all (written aside, fsynced, linked): a
			// rerun skips a copy that is there, so a torn one would lose
			// the old relay key for good.
			err = atomicfile.WriteNew(dst, b, 0o600)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", false, fmt.Errorf("the old relay credential was not set aside (%w): run nfltr join again; nothing more was changed", err)
		}
	}
	fmt.Fprintf(e.stderr, "The relay released organisation %s; joining %s.\n", held, want)
	return aside, cur != want, nil
}

// checkAside: a set-aside relay file (name f) is whole: the key parses,
// the certificate file is JSON.
func checkAside(path, f string) error {
	if f == machinecert.KeyFile {
		_, err := machinecert.LoadKey(path)
		return err
	}
	b, err := os.ReadFile(path) // #nosec G304 -- the config directory's own replaced-<org id>
	if err == nil && !json.Valid(b) {
		err = fmt.Errorf("%s: not JSON", path)
	}
	return err
}

// finishReplace swaps the organisation joined in dir+joiningSuffix in for
// dir, the old one moved to aside with the login's recovery key: one
// rename each, so a stop between them is finished by the next join
// (resumeReplace).
func finishReplace(dir, aside string, stdout io.Writer) error {
	if _, err := os.Stat(dir); err == nil {
		if err := moveDurably(dir, filepath.Join(aside, "org")); err != nil {
			return err
		}
	}
	if err := moveDurably(dir+joiningSuffix, dir); err != nil {
		return err
	}
	home, _ := os.UserHomeDir()
	if home != "" {
		for _, rec := range recoveryPlaces(home) {
			if fileExists(rec) {
				_ = moveDurably(rec, filepath.Join(aside, filepath.Base(rec))) // not moved: the key stays in $HOME
			}
		}
	}
	fmt.Fprintf(stdout, "Replaced your organisation of one: its root, issuer, recovery key and relay credential are kept in %s.\n", aside)
	restartDaemon(stdout) // it served the old organisation's issuer
	return nil
}

// restartDaemon restarts an installed nfltr daemon (agentsvc.Restart);
// tests replace it.
var restartDaemon = agentsvc.Restart

// resumeReplace finishes a replace a stop left between its renames: no
// organisation in dir, a joined one beside it.
func resumeReplace(dir string) {
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		return
	}
	if _, err := os.Stat(filepath.Join(dir+joiningSuffix, "machine", orgmachine.CertFile)); err == nil {
		_ = moveDurably(dir+joiningSuffix, dir)
	}
}

// moveDurably is atomicfile.Rename for the organisation directory swaps: a
// machine crash after it never undoes or reorders a move. A failed directory sync after the move is not an error: the move is
// done, and the steps after it (resumeReplace, the join) go on from there.
func moveDurably(from, to string) error {
	if err := atomicfile.Rename(from, to); err != nil && !errors.Is(err, atomicfile.ErrDirNotSynced) {
		return err
	}
	return nil
}

// PrepareReplace is prepareReplace for nfltr join with a machine code of
// join bundle join, in this machine's config directory.
func PrepareReplace(join []byte, yes bool, stdout, stderr io.Writer) (replacing, enrolAgain bool, err error) {
	want, err := joinOrgID(join)
	if err != nil {
		return false, false, err
	}
	e := defaultEnv()
	e.stdout, e.stderr, e.confirm = stdout, stderr, stdinConfirm
	resumeReplace(e.dir)
	aside, again, err := prepareReplace(e, want, yes)
	return aside != "", again, err
}

// JoinOrgID is the organisation a join bundle's token or code names.
func JoinOrgID(join []byte) (string, error) { return joinOrgID(join) }

// joinOrgID is the organisation a join bundle's token or code names.
func joinOrgID(join []byte) (string, error) {
	_, _, tok, err := ParseJoinBundle(join)
	if err != nil {
		return "", err
	}
	if org, _, _, ok, err := parseCode(tok); ok {
		return org, err
	}
	return orgpki.TokenOrgID(tok)
}

// stdinConfirm asks on standard input when it is a terminal (the person
// typing nfltr join); a code piped in leaves none, so the replace needs
// --replace-org.
// Confirm asks a yes/no question at the terminal of standard input; an
// error when it is none.
func Confirm(prompt string) (bool, error) { return stdinConfirm(prompt) }

func stdinConfirm(prompt string) (bool, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) { // #nosec G115 -- a file descriptor
		return false, errors.New("standard input is not a terminal")
	}
	return confirmOn(struct {
		io.Reader
		io.Writer
	}{os.Stdin, os.Stderr}, prompt)
}
