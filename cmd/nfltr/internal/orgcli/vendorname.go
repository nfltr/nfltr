// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// Who is asking, as an approver reads it. A request of another
// organisation carries only what that organisation chose: its people's
// names come from its own member log, its reason is free text. Neither
// says who they are, so neither leads a line. What this side can vouch
// for is the organisation id (checkVendor: the genesis entry names it)
// and the name this machine's approver gave that organisation when they
// approved it (nfltr access approve --vendor-name), kept here by the
// organisation's log id. The other organisation's words follow as claims,
// quoted, never alone and never first.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/internal/platform/filelock"
	"github.com/nfltr/nfltr/relay/client/termtext"
)

const (
	vendorNamesFile = "vendor-names.json"
	maxVendorName   = 40  // runes
	maxVendorNames  = 256 // organisations named on one machine
	maxClaim        = 96  // bytes of another organisation's words shown
)

// vendorName is this machine's name for one organisation.
type vendorName struct {
	ID   string `json:"id"`   // its organisation id when it was named
	Name string `json:"name"` // "": none given; the id alone is known (knowVendor)
}

// vendorNames are this machine's names, by organisation log id (none
// when no file is kept).
func vendorNames(dir string) (map[string]vendorName, error) {
	raw, err := os.ReadFile(filepath.Join(dir, vendorNamesFile)) // #nosec G304 -- the machine's own state directory
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]vendorName{}, nil
	}
	if err != nil {
		return nil, err
	}
	names := map[string]vendorName{}
	if err := json.Unmarshal(raw, &names); err != nil {
		return nil, fmt.Errorf("%s: %w", vendorNamesFile, err)
	}
	return names, nil
}

// nameVendor keeps name as this machine's name for the organisation of
// log id vorg and id vid. A name another organisation has here is
// refused: two organisations under one name would read as one.
func nameVendor(dir, vorg, vid, name string) error {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > maxVendorName || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) || r == '"' }) {
		return fmt.Errorf("--vendor-name %q: a name is 1 to %d printable characters, without quotes", name, maxVendorName)
	}
	names, unlock, err := lockVendorNames(dir)
	if err != nil {
		return err
	}
	defer unlock()
	for log, n := range names {
		if log != vorg && n.Name != "" && strings.EqualFold(n.Name, name) {
			return fmt.Errorf("--vendor-name %q is this machine's name for organisation %s already: pick another for %s", name, n.ID, vid)
		}
	}
	if !roomFor(names, vorg) {
		return fmt.Errorf("this machine names %d organisations already (%s): remove one there first", maxVendorNames, filepath.Join(dir, vendorNamesFile))
	}
	names[vorg] = vendorName{ID: vid, Name: name}
	return writeVendorNames(dir, names)
}

// knowVendor keeps the id of the organisation of log id vorg, for lines that
// know its log alone; when this machine names as many as it may, not.
func knowVendor(dir, vorg, vid string) error {
	names, unlock, err := lockVendorNames(dir)
	if err != nil {
		return err
	}
	defer unlock()
	if names[vorg].ID == vid || names[vorg].Name != "" {
		return nil
	}
	if !roomFor(names, vorg) {
		return nil
	}
	names[vorg] = vendorName{ID: vid}
	return writeVendorNames(dir, names)
}

// roomFor makes room in names for the organisation of log id vorg, at the
// cost of one that nobody named; false: every one has a name.
func roomFor(names map[string]vendorName, vorg string) bool {
	if _, held := names[vorg]; held || len(names) < maxVendorNames {
		return true
	}
	for log, n := range names {
		if n.Name == "" {
			delete(names, log)
			return true
		}
	}
	return false
}

// lockVendorNames is vendorNames for a change of them, which no other process
// makes meanwhile.
func lockVendorNames(dir string) (names map[string]vendorName, unlock func(), err error) {
	unlock, err = filelock.Lock(filepath.Join(dir, vendorNamesFile+".lock"))
	if err != nil {
		return nil, nil, err
	}
	if names, err = vendorNames(dir); err != nil {
		unlock()
		return nil, nil, err
	}
	return names, unlock, nil
}

func writeVendorNames(dir string, names map[string]vendorName) error {
	raw, err := json.MarshalIndent(names, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(dir, vendorNamesFile), append(raw, '\n'), 0o600)
}

// claim is another organisation's words s as a line shows them: quoted,
// ASCII only (no control or look-alike characters reach the terminal)
// and bounded.
func claim(s string) string {
	if len(s) > maxClaim {
		s = s[:maxClaim] + "..."
	}
	return strconv.QuoteToASCII(s)
}

// asker is who asks, as a line names them: a member as the member log
// does; a requester of another organisation (log id vorg, id vid) by
// this machine's name for that organisation when it has one, always by
// the organisation id, and by its own words only as a claim. naming is a
// name being given by this command ("": none).
func asker(dir, who, vorg, vid, naming string) string {
	if vorg == "" {
		return termtext.Safe(who)
	}
	if naming != "" {
		return fmt.Sprintf("%s (the name you are giving organisation %s; claims: %s)", strings.TrimSpace(naming), vid, claim(who))
	}
	names, _ := vendorNames(dir) // an unreadable file names nobody: the id still leads
	if n, ok := names[vorg]; ok && n.ID == vid && n.Name != "" {
		return fmt.Sprintf("%s (your name for organisation %s; claims: %s)", n.Name, vid, claim(who))
	}
	return fmt.Sprintf("organisation %s, which this machine has no name for (claims: %s)", vid, claim(who))
}

// atPlace is a request's service as a line shows it: its requester wrote it.
func atPlace(where, service string) string { return termtext.Safe(where + "/" + service) }

// reasonOf is a request's reason as a line shows it: another
// organisation's as a claim.
func reasonOf(vorg, reason string) string {
	if vorg == "" || reason == "" {
		return orDash(termtext.Safe(reason))
	}
	return "reason claimed: " + claim(reason)
}
