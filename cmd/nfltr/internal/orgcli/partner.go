// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// Another organisation's root, across its rotations, as a person sees it
// (the relay's spec/partnerroot "What the user sees"): nfltr org rotate
// writes the rotation's record to RotationFile and says to send it;
// nfltr org partner FILE takes one on a machine that works with that
// organisation, checked as any other copy is; nfltr org status shows the
// positions held.

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// RotationFile is the rotation's record nfltr org rotate writes in the
// organisation's directory: the member log's genesis entry and its newest
// rotate entry, or every change of a key once two keys signed one
// (orglog.Record, JSON; nfltr org recovery-key writes it too). It holds no secret: the owner sends
// it to the organisations that work with this one.
const RotationFile = "rotation.json"

// writeRotation writes the record of the member log lines to dir's
// RotationFile and returns its path; "" for a log with none.
func writeRotation(dir string, lines [][]byte) (string, error) {
	r := orgpki.RecordOfLog(lines)
	if r == nil || r.Rotate == nil && r.Steps == nil {
		return "", nil
	}
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, RotationFile)
	return path, atomicfile.Write(path, append(b, '\n'), 0o600)
}

// rotationSaid is what nfltr org rotate says of the record file.
func rotationSaid(w io.Writer, path string) {
	fmt.Fprintf(w, "Send %s to the organisations that work with this one (its vendors and customers), by hand: a relay can keep the rotation from them, and nfltr org partner FILE on their machines takes the file with no relay.\n", path)
}

// rotatePosition is the owner's line of nfltr org status: the root's
// rotate position and its date. Its first word is not "root": scripts
// read the root's fingerprint from the line that starts with it.
func rotatePosition(lines [][]byte) string {
	r := orgpki.RecordOfLog(lines)
	if r == nil {
		return ""
	}
	at, err := orglog.CheckRecord(*r)
	if err != nil {
		return ""
	}
	if at.N == 0 {
		return fmt.Sprintf("rotate position 0 (never rotated), root key %s", at.Key)
	}
	did := "rotated"
	if n := len(r.Steps); n > 0 && !bytes.Equal(r.Steps[n-1], r.Rotate) { // a recovery key's replacement counts too
		did = "keys last changed"
	}
	return fmt.Sprintf("rotate position %d (%s %s), root key %s", at.N, did, at.At, at.Key)
}

// partnerLines are nfltr org status's lines for the other organisations
// this machine holds: each one's root, rotate position and when this
// machine last confirmed it (nil: it holds none, or is in no
// organisation).
func partnerLines(e env, now time.Time) []string {
	ps, err := orgid.LoadPartners(filepath.Join(e.dir, "machine"))
	if err != nil {
		return nil
	}
	all := ps.All()
	if len(all) == 0 {
		return nil
	}
	out := []string{"other organisations this machine holds (their roots; nfltr org partner FILE takes a rotation's record by hand):"}
	for _, h := range all {
		if h.Second != "" {
			out = append(out, fmt.Sprintf("  %s  REFUSED: two member logs were shown for this id (%s and %s). Check with its owner, then nfltr org partner FILE", h.ID, h.Org[:12], h.Second[:12]))
			continue
		}
		out = append(out, fmt.Sprintf("  %s  root key %s, rotate position %d, last confirmed %s (%s ago)", h.ID, h.Root, h.N, h.At.UTC().Format(time.RFC3339), now.Sub(h.At).Truncate(time.Minute)))
	}
	return out
}

// cmdPartner is nfltr org partner FILE: take the rotation's record
// another organisation's owner sent, on a machine that works with that
// organisation. The record is checked as the relay's copy and a
// session's are (orgid.Partners.Take): its genesis under its own root
// key, its rotate entry under a recovery key that genesis names, its
// position above the one this machine holds. A person who runs it has
// checked the file's origin with the owner: it pins the member log by
// hand.
func cmdPartner(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org partner", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "replace the member log this machine follows for the organisation without asking on the terminal (scripts)")
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageError{errors.New("usage: nfltr org partner FILE|- (the record file another organisation's owner sent; nfltr org rotate writes it there)")}
	}
	dir := filepath.Join(e.dir, "machine")
	if _, err := os.Stat(filepath.Join(dir, orgmachine.CertFile)); err != nil {
		return errors.New("this machine is in no organisation, so it holds no other organisation's root: nfltr join first; nothing was changed")
	}
	var b []byte
	var err error
	if fs.Arg(0) == "-" {
		b, err = io.ReadAll(io.LimitReader(e.stdin, 64*orglog.MaxEntrySize))
	} else {
		b, err = os.ReadFile(fs.Arg(0)) // #nosec G304 -- the file the person names
	}
	if err != nil {
		return fmt.Errorf("%w; nothing was changed", err)
	}
	var r orglog.Record
	if err := json.Unmarshal(b, &r); err != nil {
		return fmt.Errorf("%s is not a rotation's record (the file nfltr org rotate writes: %s in the organisation's directory): %w; nothing was changed", fs.Arg(0), RotationFile, err)
	}
	root, err := orglog.CheckRecord(r)
	if err != nil {
		return fmt.Errorf("%s: %w; nothing was changed. Ask the organisation's owner for the file nfltr org rotate wrote", fs.Arg(0), err)
	}
	id, err := orgid.OrgIDOfKey(root.First)
	if err != nil {
		return err
	}
	if ownOrg(e, dir) == id {
		return fmt.Errorf("%s is this machine's own organisation's record (%s): its machines follow the root by themselves; nothing was changed", fs.Arg(0), id)
	}
	ps, err := orgid.LoadPartners(dir)
	if err != nil {
		return err
	}
	if h, ok := ps.Held(id); ok && h.Org != root.Org && !*yes {
		q := fmt.Sprintf("This machine follows member log %s of organisation %s (root key %s, rotate position %d). The file is of another member log, %s, under the same id: taking it drops the one followed, and every session and grant under it. Only the organisation's owner can say which is theirs. Replace it? [y/N] ", h.Org[:12], id, h.Root, h.N, root.Org[:12])
		if e.confirm == nil {
			return fmt.Errorf("the file is of member log %s of organisation %s, and this machine follows %s: replacing it needs a yes at a terminal, or --yes; nothing was changed", root.Org[:12], id, h.Org[:12])
		}
		if ok, err := e.confirm(q); err != nil || !ok {
			return errors.Join(errors.New("nothing was changed"), err)
		}
	}
	if h, ok := ps.Held(id); ok && h.Org == root.Org && h.Record != nil && !*yes {
		if _, err := orglog.Goes(*h.Record, r); err != nil { // the relay or a thief showed one of the two
			if e.confirm == nil {
				return fmt.Errorf("the file and what this machine holds of organisation %s (root key %s, rotate position %d) part at a change of its keys: somebody else than the owner made one of the two. Ask the owner which root key is theirs; the file's is %s. Taking it needs a yes at a terminal, or --yes; nothing was changed", id, h.Root, h.N, root.Key)
			}
			q := fmt.Sprintf("Organisation %s: this machine holds root key %s (rotate position %d), and the file, with root key %s, leaves out a change of its keys this machine took. Somebody else than the owner made one of the two. Has the owner told you, not through this relay, that %s is theirs? [y/N] ", id, h.Root, h.N, root.Key, root.Key)
			if ok, err := e.confirm(q); err != nil || !ok {
				return errors.Join(errors.New("nothing was changed"), err)
			}
		}
	}
	h, moved, err := ps.Take(orgid.Pin{Genesis: root.Org, Hand: true}, r, e.now())
	switch {
	case errors.Is(err, orgid.ErrPartnerReplay):
		held, _ := ps.Held(id)
		return fmt.Errorf("this machine already holds a newer root of organisation %s (rotate position %d; the file's is %d): nothing was changed. Ask its owner for the file of its newest rotation (nfltr org rotate writes it; nfltr org status there shows the position)", id, held.N, root.N)
	case err != nil:
		return fmt.Errorf("%w; nothing was changed", err)
	case !moved:
		fmt.Fprintf(e.stdout, "organisation %s: this machine already holds root key %s (rotate position %d); nothing was changed.\nNext: nfltr org status shows it.\n", id, h.Root, h.N)
		return nil
	}
	fmt.Fprintf(e.stdout, "organisation %s: this machine now holds root key %s (rotate position %d, made %s). Sessions under another root of it end, and its machines are admitted under this one only.\nNext: nfltr org status shows it; compare the root key with nfltr org status on that organisation's machine.\n", id, h.Root, h.N, h.Since)
	return nil
}

// ownOrg is the id of the organisation this machine is in (its machine
// directory's, else the organisation it holds the issuer of), "" when it
// reads neither.
func ownOrg(e env, dir string) string {
	if m, err := orgmachine.Open(dir); err == nil {
		return m.OrgID()
	}
	if !orgissuer.Exists(e.dir) {
		return ""
	}
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return ""
	}
	defer s.Unlock()
	if iss, err := s.Open(); err == nil {
		return iss.OrgID()
	}
	return ""
}
