// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr org init run again on the machine of an organisation with a member
// log. An init stopped after the organisation was made (Ctrl-C, a relay
// lost while it bound the account or joined) said "nothing to do" and left
// this machine out of its own organisation; it now finishes what is
// missing, under one unlock of the root.

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agentsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/steps"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// initMarker is the file in the organisation's directory nfltr org init
// writes before its first change and removes as its last step: present,
// an init stopped and a re-run finishes it; absent, the init finished (or
// a version before the marker made the organisation, which may lack a rule
// or a delegation on purpose), and a re-run changes nothing.
const initMarker = steps.InitMarker

// initMarkerText is the marker's first line; each later line "made PATH"
// names a file that init makes, none of which existed when it wrote the
// marker. A marker of an earlier version lists none.
const initMarkerText = "nfltr org init has not finished: run it again\n"

// initMade is the files nfltr org init makes before its organisation
// exists: the root (either kind's), the issuer key, the member log, its
// checkpoint and both recovery keys.
func initMade(dir, label, recOut string) []string {
	return []string{
		filepath.Join(dir, "root-"+label+".key"), filepath.Join(dir, "root-"+label+".enclave"),
		filepath.Join(dir, orgissuer.IssuerKeyFile), filepath.Join(dir, orgissuer.MemberLogFile), filepath.Join(dir, orgissuer.CheckpointFile),
		recOut, recOut + ".2",
	}
}

func writeInitMarker(dir string, made []string) error {
	var b strings.Builder
	b.WriteString(initMarkerText)
	for _, p := range made {
		abs, err := filepath.Abs(p)
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "made %s\n", abs)
	}
	return atomicfile.Write(filepath.Join(dir, initMarker), []byte(b.String()), 0o600)
}

// removeInitMade removes the files the marker in dir lists that exist,
// returning them: the keys of an init stopped before its organisation
// existed, which certify nothing.
func removeInitMade(dir string) ([]string, error) {
	b, err := os.ReadFile(filepath.Join(dir, initMarker)) // #nosec G304 -- init's own marker in the organisation's directory
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var gone []string
	for _, line := range strings.Split(string(b), "\n") {
		p, ok := strings.CutPrefix(line, "made ")
		if !ok || !filepath.IsAbs(p) {
			continue
		}
		if err := os.Remove(p); err == nil { // #nosec G703 -- a path init wrote to its own 0600 marker before it made that file
			gone = append(gone, p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return gone, err
		}
	}
	return gone, nil
}

// clearStoppedInit, before an init makes anything and with no
// organisation in e.dir, removes what an earlier init that stopped (killed,
// its terminal lost) had made and says so; files it did not make stay, and
// stoppedInit names any left.
func clearStoppedInit(e env) error {
	gone, err := removeInitMade(e.dir)
	if err != nil {
		return fmt.Errorf("an earlier nfltr org init stopped before it made the organisation; removing what it made: %w; nothing else was changed", err)
	}
	if len(gone) > 0 {
		fmt.Fprintf(e.stdout, "An earlier nfltr org init stopped before it made the organisation: removed the files it had made, which certified nothing: %s\n", strings.Join(gone, " "))
	}
	return initFinished(e.dir)
}

// initStopped reports whether an nfltr org init in dir stopped before its
// last step.
func initStopped(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, initMarker))
	return err == nil
}

// initFinished removes the marker: nfltr org init's last step.
func initFinished(dir string) error {
	if err := os.Remove(filepath.Join(dir, initMarker)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// rootToFinish opens iss's root for n signatures, or refuses before
// anything changes.
func rootToFinish(iss *orgpki.Issuer, e env, why string, n int) (batchSigner, error) {
	keys, err := rootKeysOf(iss.RootKind(), e)
	if err != nil {
		return nil, err
	}
	if _, ok := keys.(fileRoot); ok && e.talk == nil { // its passphrase is read at a terminal
		if err := terminalAttached("the file root's passphrase"); err != nil {
			return nil, fmt.Errorf("%w: run it at a terminal: nfltr org init; nothing was changed", err)
		}
	}
	return keys.OpenBatch(iss.RootLabel(), iss.Root().PublicKey, why, n)
}

// bindMissing binds a finished organisation to this machine's relay account
// when the account holds none: the init's own bind was refused (this nfltr
// or the relay was too old, the relay is called by a name it does not know)
// or did not arrive, and nothing else binds it later.
func bindMissing(e env) error {
	if e.relay == nil {
		return nil
	}
	api, err := e.relay()
	if err != nil { // in no relay account: nothing to bind to
		return nil
	}
	var a struct {
		OrgID *string `json:"org_id"`
	}
	if err := api.Do(http.MethodGet, orgBindPath, nil, &a); err != nil || a.OrgID == nil || *a.OrgID != "" {
		return nil
	}
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return err
	}
	iss, err := s.Open()
	s.Unlock() // the bind changes nothing here
	if err != nil {
		return err
	}
	root, err := rootToFinish(iss, e, "bind the organisation to this machine's relay account", 1)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	bindRelay(e, iss.OrgID(), iss.Root(), root)
	return nil
}

// finishInit finishes nfltr org init on this machine's organisation: the
// default rule, the relay binding and this machine's join (when it has a
// relay account and is in no organisation), and its admin delegation. A
// finished one changes nothing and names the next step.
func finishInit(recOut string, e env) error {
	if !initStopped(e.dir) { // finished: nothing is inferred missing, but the relay's binding, which the relay itself says
		if err := bindMissing(e); err != nil {
			return err
		}
		if _, err := os.Stat(filepath.Join(e.dir, "machine", orgmachine.CertFile)); err == nil {
			fmt.Fprintln(e.stdout, "The organisation is made already and this machine is in it: nothing to do (nfltr org status shows it).\nNext: nfltr machines add <name> adds a machine.")
		} else {
			fmt.Fprintln(e.stdout, "The organisation is made already: nothing to do (nfltr org status shows it).")
		}
		return nil
	}
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return err
	}
	iss, err := s.Open()
	if err != nil {
		s.Unlock()
		return err
	}
	gs, now := iss.Groups(), e.now()
	needRule := false
	if p, err := iss.Policy(); err == nil && p.Number == 0 && slices.Contains(gs, defaultGroup) {
		needRule = true
	}
	joined, join, delegate := false, false, false
	if m, err := orgmachine.Open(filepath.Join(e.dir, "machine")); err == nil {
		cert, _ := m.Current()
		id, err := orglog.KeyID(cert.PublicKey)
		if err != nil {
			s.Unlock()
			return err
		}
		st := iss.MemberLogState()
		_, admin := st.Admins[id]
		joined, delegate = true, !admin && !st.Undelegated[id] // one undelegated stays so
	} else if e.self != nil {
		if _, err := e.self(); err == nil {
			if e.mailbox != nil { // before the root is asked: a relay it cannot reach is the fix to name
				if _, err := e.mailbox(); err != nil {
					s.Unlock()
					return fmt.Errorf("%w; the organisation is made, this machine is not in it yet: run nfltr org init again then", err)
				}
			}
			join, delegate = true, true
		} else if !errors.Is(err, os.ErrNotExist) {
			s.Unlock()
			return fmt.Errorf("this machine's relay certificate: %w", err)
		}
	}
	n := 0
	for _, need := range []bool{needRule, join, join, delegate} { // join: the relay binding and its code
		if need {
			n++
		}
	}
	if n == 0 {
		s.Unlock()
		installed := agentsvc.Installed
		if e.installed != nil {
			installed = e.installed
		}
		if joined && e.daemon != nil && !installed() { // stopped before it installed this machine's service
			return initDone("The organisation is made already and this machine is in it.", recOut, e)
		}
		if err := initFinished(e.dir); err != nil { // nothing else was left
			return err
		}
		if joined {
			fmt.Fprintln(e.stdout, "The organisation is made already and this machine is in it: nothing to do (nfltr org status shows it).\nNext: nfltr machines add <name> adds a machine.")
			return nil
		}
		if e.self == nil {
			fmt.Fprintln(e.stdout, "The organisation is made already: nothing to do (nfltr org status shows it).")
			return nil
		}
		ready, err := joinSelf(gs, nil, e) // no relay account here: it says how to join after nfltr login
		if err != nil {
			return err
		}
		fmt.Fprintln(e.stdout, ready)
		return nil
	}
	root, err := rootToFinish(iss, e, "finish making the organisation (an earlier nfltr org init stopped)", n)
	if err != nil {
		s.Unlock()
		return err
	}
	defer func() { _ = root.Close() }()
	if needRule {
		if err := defaultRule(s, root, iss.OrgID(), gs, now); err != nil {
			s.Unlock()
			return err
		}
	}
	var code ed25519.PrivateKey
	if join {
		bindRelay(e, iss.OrgID(), iss.Root(), root)
		line, c, err := codeEntry(root, iss.MemberLog(), ownCode(ownerPerson(iss.OrgID()), gs), now.Add(JoinBundleTTL), now)
		if err == nil {
			_, err = iss.AppendLog(line, now)
		}
		if err != nil {
			s.Unlock()
			return fmt.Errorf("this machine's code: %w", err)
		}
		code = c
	}
	s.Unlock()
	ready := "The organisation is made and this machine is in it."
	if join {
		if ready, err = joinSelf(gs, code, e); err != nil {
			return err
		}
	}
	if delegate {
		if err := adminSelf(root, e); err != nil {
			return err
		}
	}
	return initDone(ready, recOut, e)
}
