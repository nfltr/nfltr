// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// The organisation's three keys: two
// of its root and its two recovery keys replace the third. nfltr org rotate
// replaces the root with both recovery keys, nfltr org recovery-key a
// recovery key with the root and the other one.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// secondFile is what nfltr org init adds to the first recovery key's file
// name for the second's.
const secondFile = ".2"

// newFile is what nfltr org recovery-key adds to a file's name until the
// member log names the new key in it.
const newFile = ".new"

// fileList is a flag given once for each file.
type fileList []string

func (l *fileList) String() string     { return strings.Join(*l, ",") }
func (l *fileList) Set(s string) error { *l = append(*l, s); return nil }

// readRecoveryKeys is every recovery key in files; - (standard input) may
// hold two, one after the other.
func readRecoveryKeys(files []string, e env) ([]ed25519.PrivateKey, error) {
	var out []ed25519.PrivateKey
	for _, f := range files {
		var data []byte
		var err error
		if f == "-" {
			data, err = io.ReadAll(io.LimitReader(e.stdin, 64<<10))
		} else {
			data, err = os.ReadFile(f) // #nosec G304 -- the owner's own recovery key file
		}
		if err != nil {
			return nil, err
		}
		if b, _ := pem.Decode(data); b == nil && len(bytes.TrimSpace(data)) > 0 { // in words, from paper
			ks, err := recoveryFromWords(string(data))
			if err != nil {
				return nil, fmt.Errorf("%s holds no recovery key, as its file or in words: %w", f, err)
			}
			out = append(out, ks...)
			continue
		}
		for first := true; first || len(bytes.TrimSpace(data)) > 0; first = false {
			k, err := orgissuer.ReadKey(data, orgissuer.PEMRecovery)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			out = append(out, k)
			_, data = pem.Decode(data)
		}
	}
	return out, nil
}

// recoveryPlace is the place of the recovery key pub among k (0: the first,
// whose certificate first is), or why it is none.
func recoveryPlace(k orglog.Keys, first *x509.Certificate, pub crypto.PublicKey) (int, error) {
	id, err := orglog.KeyID(pub)
	if err != nil {
		return 0, err
	}
	if first.PublicKey.(ed25519.PublicKey).Equal(pub) {
		return 0, nil
	}
	if len(k.Recovery) == 2 && k.Recovery[1] == id {
		return 1, nil
	}
	for i, c := range k.RecoveryChange {
		if c.Old == id {
			return 0, fmt.Errorf("not this organisation's recovery key any more: recovery key %d was replaced on %s, and %s is the key it was", i+1, c.At, id)
		}
	}
	return 0, errors.New("not this organisation's recovery key")
}

// rotators are the recovery keys that sign iss's next root: the first, and
// the second when both do (nil: an organisation made before two did, given
// its first alone). A second one beside the only file given is found by
// itself.
func rotators(iss *orgpki.Issuer, given []ed25519.PrivateKey, files []string) (first, second ed25519.PrivateKey, err error) {
	var at [2]ed25519.PrivateKey
	for _, k := range given {
		i, err := recoveryPlace(iss.Keys(), iss.Recovery(), k.Public())
		if err != nil {
			return nil, nil, err
		}
		at[i] = k
	}
	joint := iss.Keys().Joint
	if joint && (at[0] == nil || at[1] == nil) && len(files) == 1 && files[0] != "-" {
		beside := files[0] + secondFile
		if at[0] == nil {
			beside = strings.TrimSuffix(files[0], secondFile)
		}
		if data, err := os.ReadFile(beside); err == nil { // #nosec G304 -- the file beside the one the owner named
			if k, err := orgissuer.ReadKey(data, orgissuer.PEMRecovery); err == nil {
				if i, err := recoveryPlace(iss.Keys(), iss.Recovery(), k.Public()); err == nil {
					at[i] = k
				}
			}
		}
	}
	switch {
	case joint && (at[0] == nil || at[1] == nil):
		have, want := 1, 2
		if at[0] == nil {
			have, want = 2, 1
		}
		return nil, nil, fmt.Errorf("this organisation's root is replaced by both recovery keys, and this is recovery key %d alone; nothing was made. Give recovery key %d too: nfltr org rotate --recovery-key-file FILE --recovery-key-file OTHER. If it is lost and the root still signs, replace it first: nfltr org recovery-key --keep FILE", have, want)
	case at[0] == nil:
		return nil, nil, errors.New("this is the second recovery key, and the first one's certificate makes the new root; nothing was made. Give the first too: nfltr org rotate --recovery-key-file FIRST --recovery-key-file SECOND")
	}
	return at[0], at[1], nil
}

// whoRotated is which keys certified a new root, for a person.
func whoRotated(second ed25519.PrivateKey) string {
	if second != nil {
		return "both recovery keys"
	}
	return "the recovery key"
}

// confirmTwo asks before the first entry two keys sign in an organisation
// made before v2.1.146: there is no way back from it, and a machine that
// runs an older nfltr does not take it. scripted is the command that does not ask.
func confirmTwo(e env, scripted string) error {
	const what = "This organisation was made before nfltr v2.1.146, and one recovery key alone replaces its root. After this change two of its three keys (the root and the two recovery keys) are needed to replace the third, for good. A machine that runs an older nfltr does not take the change: it still trusts the replaced key, and lets nobody in after 7 days at most, until it is updated (nfltr update there): update every machine first"
	if e.confirm == nil {
		return fmt.Errorf("%s. No terminal is attached to say yes on; nothing was changed: %s", what, scripted)
	}
	if ok, err := e.confirm(what + ". Go on? [y/N] "); err != nil || !ok {
		return errors.Join(errors.New("nothing was changed"), err)
	}
	return nil
}

// rotateEntry is the member log ch's next entry: the key of the certificate
// root in place of the organisation's root, signed by the recovery key rec, and by second when not nil.
func rotateEntry(ch [][]byte, rec, second ed25519.PrivateKey, root *x509.Certificate, now time.Time) ([]byte, error) {
	k, err := orglog.EncodeKey(root.PublicKey)
	if err != nil {
		return nil, err
	}
	org, prev, n, err := head(ch)
	if err != nil {
		return nil, err
	}
	if second == nil {
		return orgpki.SignLogEntry(rec, org, prev, n, orglog.OpRotate, orglog.Rotate{Root: k}, now)
	}
	return orgpki.SignBothLogEntry(rec, second, org, prev, n, orglog.OpRotate, &orglog.RotateBoth{Crit: true, Root: k, Cert: base64.StdEncoding.EncodeToString(root.Raw)}, now)
}

// swap is one replacement of a recovery key.
type swap struct {
	keep     ed25519.PrivateKey
	at       int                // the place of the key that goes
	old      string             // its KeyID
	next     ed25519.PrivateKey // the new key
	out      string             // its file
	recorded bool               // the member log holds the entry: a run before this one wrote it
}

// pending is the new key's file until the member log names it.
func (s swap) pending() string { return s.out + newFile }

func cmdRecoveryKey(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org recovery-key", flag.ContinueOnError)
	keepFile := fs.String("keep", "", "the recovery key `FILE` you still trust, - for stdin (required): the other one is replaced")
	recOut := fs.String("recovery-out", "", "write the new recovery key to `FILE` (0600; default: where nfltr org init writes it, "+defaultRecovery+", or "+defaultRecovery+secondFile+" for the second)")
	yes := fs.Bool("yes", false, "do not ask on the terminal (scripts)")
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	if *keepFile == "" || fs.NArg() != 0 {
		return usageError{errors.New("usage: nfltr org recovery-key --keep FILE|- [--recovery-out FILE] [--yes] (FILE: the recovery key you still trust; the other one is replaced)")}
	}
	kept, err := readRecoveryKeys([]string{*keepFile}, e)
	if err != nil {
		return fmt.Errorf("%w; nothing was changed", err)
	}
	if len(kept) != 1 {
		return errors.New("--keep takes one recovery key, the one you still trust: the other one is replaced; nothing was changed")
	}
	v, err := readRoot(e)
	if err != nil {
		return err
	}
	l, err := openKeyLog(e, v)
	if err != nil {
		return err
	}
	keys := l.keys
	s, err := planSwap(l, kept[0], *recOut, e)
	l.close() // the question and the root's approval wait for a person: the issuer serves meanwhile
	if err != nil {
		return err
	}
	if !s.recorded {
		if err := confirmSwap(e, s, keys, *keepFile, *yes); err != nil {
			return err
		}
	}
	if err := s.do(e, v); err != nil {
		return err
	}
	return s.said(e, v)
}

// keyLog is the organisation's member log where its issuer is: in this
// machine's directory, locked until close, or, once the issuer moved,
// behind the relay.
type keyLog struct {
	keys     orglog.Keys
	recovery *x509.Certificate // the first recovery key's
	lines    [][]byte
	cp       []byte // the checkpoint it carries
	rules    int64  // the number of the access rules in force
	append   func(line []byte) error
	put      func(cp []byte) error
	close    func()
}

// openKeyLog reads it, and refuses one whose root is not this machine's.
func openKeyLog(e env, v rootView) (*keyLog, error) {
	open := hereKeyLog
	if v.moved {
		open = farKeyLog
	}
	l, err := open(e, v)
	if err != nil {
		return nil, err
	}
	id, err := orglog.KeyID(v.pins.Root.PublicKey)
	switch {
	case err != nil:
	case l.keys.Root == "":
		err = errors.New("this organisation has no member log (an nfltr from before it made the organisation), so it has one recovery key and nothing replaces it; nothing was changed. Next: nfltr org status")
	case l.keys.Root != id:
		err = errors.New("the member log names another root than this machine's: nfltr org rotate stopped half way, or ran on another machine; nothing was changed. Next: nfltr org rotate again here, or this command on the machine with the new root")
	default:
		return l, nil
	}
	l.close()
	return nil, err
}

func hereKeyLog(e env, _ rootView) (*keyLog, error) {
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return nil, err
	}
	iss, err := s.Open()
	if err != nil {
		s.Unlock()
		return nil, err
	}
	l := &keyLog{keys: iss.Keys(), recovery: iss.Recovery(), lines: iss.MemberLog(), cp: iss.Checkpoint(), close: s.Unlock}
	if p, err := iss.Policy(); err == nil {
		l.rules = p.Number
	}
	l.append = func(line []byte) error {
		_, err := iss.AppendLog(line, e.now())
		return err
	}
	l.put = func(cp []byte) error {
		if _, err := iss.TakeCheckpointAt(cp, e.now()); err != nil {
			return err
		}
		return s.WriteCheckpoint(cp)
	}
	return l, nil
}

func farKeyLog(e env, v rootView) (*keyLog, error) {
	b, err := openPeople(e, v)
	if err != nil {
		return nil, err
	}
	wait := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), orgenrol.AnswerWait+30*time.Second)
	}
	ctx, cancel := wait()
	defer cancel()
	l, cp, err := orgenrol.ReadLogCheckpoint(ctx, b.mb, v.pins.OrgID, v.pins.Root.PublicKey, 0)
	if err != nil {
		return nil, fmt.Errorf("the organisation's member log: %w; nothing was changed", err)
	}
	if l == nil {
		return nil, fmt.Errorf("the relay holds no member log of organisation %s: start its issuer (nfltr up on the machine it moved to), then run this again; nothing was changed", v.pins.OrgID)
	}
	k := l.Keys()
	return &keyLog{keys: k, recovery: orgid.RecoveryNow(v.recovery, k), lines: l.Chain(), cp: cp, close: func() {},
		append: func(line []byte) error {
			ctx, cancel := wait()
			defer cancel()
			_, err := orgenrol.SendLog(ctx, b.mb, v.pins.OrgID, line, orgenrol.AnswerWait)
			return err
		},
		put: func(cp []byte) error {
			ctx, cancel := wait()
			defer cancel()
			return orgenrol.SendCheckpoint(ctx, b.mb, v.pins.OrgID, cp, orgenrol.AnswerWait)
		}}, nil
}

// recoveryNow is the certificate of the organisation's first recovery key
// today: what an invite pins. A member log that is not read leaves the one
// this machine's own log names; a join by a replaced one is refused and says so.
func recoveryNow(e env, v rootView) *x509.Certificate {
	if l, err := openKeyLog(e, v); err == nil {
		defer l.close()
		return l.recovery
	}
	return v.recovery
}

// planSwap is the replacement of the recovery key beside keep, checked
// before anything is asked or written.
func planSwap(l *keyLog, keep ed25519.PrivateKey, out string, e env) (swap, error) {
	k := l.keys
	place, err := recoveryPlace(k, l.recovery, keep.Public())
	if err != nil {
		return swap{}, fmt.Errorf("%w; nothing was changed", err)
	}
	s := swap{keep: keep, at: 1 - place, old: k.Recovery[1-place], out: out}
	if s.out == "" {
		p, err := defaultRecoveryPath(e.home, "nfltr org recovery-key --keep FILE")
		if err != nil {
			return swap{}, err
		}
		if s.at == 1 {
			p += secondFile
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
			return swap{}, err
		}
		s.out = p
	}
	// A run that stopped left its new key in pending: one the log names is
	// finished, one it does not certifies nothing and is used now.
	if data, err := os.ReadFile(s.pending()); err == nil { // #nosec G304 -- the owner's own key file
		if s.next, err = orgissuer.ReadKey(data, orgissuer.PEMRecovery); err != nil {
			return swap{}, fmt.Errorf("%s: %w. An earlier nfltr org recovery-key did not finish writing it: delete that file and run this again; nothing was changed", s.pending(), err)
		}
		id, err := orglog.KeyID(s.next.Public())
		if err != nil {
			return swap{}, err
		}
		if s.recorded = slices.Contains(k.Recovery, id); s.recorded {
			s.old = k.RecoveryChange[s.at].Old
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return swap{}, err
	}
	if data, err := os.ReadFile(s.out); err == nil { // #nosec G304 -- the owner's own key file
		if held, err := orgissuer.ReadKey(data, orgissuer.PEMRecovery); err != nil || keyID(held) != s.old {
			return swap{}, fmt.Errorf("%s exists and is not the recovery key that is replaced: it is not written over; nothing was changed. Name another place: nfltr org recovery-key --keep FILE --recovery-out OTHER", s.out)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return swap{}, err
	}
	if !k.Joint && len(k.RootChange.By) == 1 && k.RootChange.By[0] == keyID(keep) {
		// orglog refuses it (HAND): asked before the root is.
		return swap{}, errors.New("the recovery key in --keep made this organisation's root alone (nfltr org rotate with one key), so it and the root count as one key; nothing was changed. Replace the root with both recovery keys first: nfltr org rotate --recovery-key-file FIRST --recovery-key-file SECOND, then run this again. If the other recovery key is lost, that is not possible: make a new organisation (nfltr org init)")
	}
	return s, nil
}

func keyID(k crypto.Signer) string {
	id, _ := orglog.KeyID(k.Public())
	return id
}

// confirmSwap says what the replacement does, and asks.
func confirmSwap(e env, s swap, k orglog.Keys, keepFile string, yes bool) error {
	if yes {
		return nil
	}
	if !k.Joint {
		if err := confirmTwo(e, "nfltr org recovery-key --keep "+keepFile+" --yes"); err != nil {
			return err
		}
	}
	last := ""
	if at := k.RecoveryChange[s.at].At; at != "" {
		last = " (itself made on " + at + ")"
	}
	q := fmt.Sprintf("Recovery key %d of the organisation, %s%s, is replaced by a new one, written to %s. The key in %s stays: it and the root sign the change. The old key signs nothing from then on. Go on? [y/N] ", s.at+1, s.old, last, s.out, keepFile)
	if e.confirm == nil {
		return fmt.Errorf("recovery key %d (%s) is replaced for good, and no terminal is attached to say yes on; nothing was changed: nfltr org recovery-key --keep %s --yes", s.at+1, s.old, keepFile)
	}
	if ok, err := e.confirm(q); err != nil || !ok {
		return errors.Join(errors.New("nothing was changed"), err)
	}
	return nil
}

// do writes the new key, has the root and the kept key sign the entry and
// the root the log's next checkpoint, under one approval, and puts the key
// in its place. Each step is found done by the next run.
func (s *swap) do(e env, v rootView) error {
	made := s.next == nil
	if made {
		var err error
		if _, s.next, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return err
		}
		if err := orgissuer.WriteKey(s.pending(), orgissuer.PEMRecovery, s.next, true); err != nil {
			return fmt.Errorf("the new recovery key: %w; nothing was changed", err)
		}
	}
	teststep.Here("org-recovery-key/entry")
	keys, err := rootKeysOf(v.pins.RootKind, e)
	if err != nil {
		return err
	}
	root, err := keys.OpenBatch(v.pins.RootLabel, v.pins.Root.PublicKey, fmt.Sprintf("replace recovery key %d of organisation %s", s.at+1, v.pins.OrgID), 2)
	if err != nil {
		if made { // MADE: an earlier run's may be in the member log already
			_ = os.Remove(s.pending()) // it certifies nothing
		}
		return err
	}
	defer func() { _ = root.Close() }()
	l, err := openKeyLog(e, v)
	if err != nil {
		return err
	}
	defer l.close()
	now := e.now()
	if err := forgetRecoverySafe(e.dir); err != nil { // SAFE: before the log names the new key
		return fmt.Errorf("%w; run this command again", err)
	}
	if !s.recorded {
		line, err := s.entry(l.lines, root, v.pins.OrgID, now)
		if err != nil {
			return err
		}
		if err := l.append(line); err != nil {
			return fmt.Errorf("the member log: %w. Run this command again: it goes on from where it stopped", err)
		}
		l.lines = append(l.lines, line)
	}
	teststep.Here("org-recovery-key/checkpoint")
	if err := newCheckpoint(e, l, root, now); err != nil {
		return fmt.Errorf("the recovery key is replaced, but the member log's checkpoint is not signed: %w. Run this command again to finish", err)
	}
	teststep.Here("org-recovery-key/file")
	if _, err := os.Stat(s.out); err == nil {
		if err := os.Rename(s.out, s.aside(now)); err != nil {
			return fmt.Errorf("the recovery key is replaced, but the new one is still in %s: %w. Run this command again to finish", s.pending(), err)
		}
	}
	if err := os.Rename(s.pending(), s.out); err != nil {
		return fmt.Errorf("the recovery key is replaced, but the new one is still in %s: %w. Run this command again to finish", s.pending(), err)
	}
	return nil
}

// aside is where the replaced key's file goes.
func (s *swap) aside(now time.Time) string {
	return s.out + ".replaced-" + now.UTC().Format("20060102T150405")
}

// entry is the recovery-keys entry of s, next in the member log ch.
func (s *swap) entry(ch [][]byte, root crypto.Signer, orgID string, now time.Time) ([]byte, error) {
	org, prev, n, err := head(ch)
	if err != nil {
		return nil, err
	}
	b := &orglog.RecoveryKeys{Crit: true, Recovery: make([]string, 2)}
	if b.Recovery[s.at], err = orglog.EncodeKey(s.next.Public()); err != nil {
		return nil, err
	}
	if b.Recovery[1-s.at], err = orglog.EncodeKey(s.keep.Public()); err != nil {
		return nil, err
	}
	if s.at == 0 {
		c, err := orgpki.NewRecovery(s.next, orgID, now)
		if err != nil {
			return nil, err
		}
		b.Cert = base64.StdEncoding.EncodeToString(c.Raw)
	}
	return orgpki.SignBothLogEntry(root, s.keep, org, prev, n, orglog.OpRecoveryKeys, b, now)
}

// newCheckpoint has root sign the member log l as it is now, unless the
// checkpoint it carries names its last entry: every machine learns of the
// change within a checkpoint's life, whatever the relay keeps back.
func newCheckpoint(e env, l *keyLog, root crypto.Signer, now time.Time) error {
	log, err := orgpki.PinMemberLog(root.Public(), l.lines)
	if err != nil {
		return err
	}
	last, _ := log.Head()
	newest := ownNewest(e.dir)
	var issuers *big.Int
	if cp, err := orglog.ParseCheckpoint(l.cp); err == nil {
		if cp.Head == last {
			return nil
		}
		newest.Rules, newest.Version = max(newest.Rules, cp.Rules), max(newest.Version, cp.Version)
		issuers, _ = new(big.Int).SetString(cp.Issuers, 10)
	}
	newest.Rules = max(newest.Rules, l.rules)
	cp, err := orglog.SignCheckpoint(root, orglog.NewCheckpoint(log, issuers, newest, now))
	if err != nil {
		return err
	}
	return l.put(cp)
}

// said is what the owner reads and does next.
func (s *swap) said(e env, v rootView) error {
	fmt.Fprintf(e.stdout, "recovery key %d is replaced: %s in place of %s.\nThe new key is in %s: move it offline now, to another place than the other recovery key. Whoever holds two of the root and the two recovery keys has the organisation.\n",
		s.at+1, keyID(s.next), s.old, s.out)
	if old, _ := filepath.Glob(s.out + ".replaced-*"); len(old) > 0 {
		fmt.Fprintf(e.stdout, "The old key is in %s: no machine takes it any more, so delete it.\n", strings.Join(old, ", "))
	}
	if s.at == 0 {
		fmt.Fprintln(e.stdout, "Join codes made before this name the old key and are refused: make them again (nfltr machines add NAME).")
	}
	fmt.Fprintln(e.stdout, askLater)
	fmt.Fprintln(e.stdout, "Next: nfltr org status here and on a member machine shows the new key and its date.")
	l, err := openKeyLog(e, v)
	if err != nil {
		return err
	}
	defer l.close()
	record, err := writeRotation(e.dir, l.lines)
	if err != nil {
		return fmt.Errorf("the recovery key is replaced, but %s was not written for the organisations that work with this one: %w. They get it from the relay too", RotationFile, err)
	}
	if record != "" {
		fmt.Fprintf(e.stdout, "Send %s to the organisations that work with this one, by hand: a relay can keep the change from them, and nfltr org partner FILE there takes it.\n", record)
	}
	return nil
}

// keyLines are nfltr org status's lines of the organisation's keys, on every
// machine: both recovery keys, when each last changed and who signed it, and
// which keys replace the root. None begins with the word root or recovery:
// scripts take a join's two fingerprints from the lines that do.
func keyLines(k orglog.Keys) []string {
	if k.Root == "" {
		return nil
	}
	var out []string
	for i, id := range k.Recovery {
		l := fmt.Sprintf("recovery-key %d  %s", i+1, id)
		if c := k.RecoveryChange[i]; c.Old != "" {
			l += fmt.Sprintf(" (in place of %s since %s, entry %d; not your doing? then someone holds two of the organisation's keys)", c.Old, c.At, c.N)
		}
		out = append(out, l)
	}
	if k.Joint {
		return append(out, "to replace a key  two of the root and the two recovery keys (nfltr org rotate, nfltr org recovery-key)")
	}
	return append(out, "to replace the root  one recovery key alone (made before v2.1.146). Once every machine runs v2.1.146 or newer, nfltr org recovery-key --keep FILE on the root's machine makes it two keys of three, for good")
}

// passedLines are nfltr org status's lines of the member log's entries this
// nfltr does not know: those it passed over, and the one it stops at, with
// the error that is.
func passedLines(over []orglog.Passed, stop *orglog.Passed) (lines []string, err error) {
	for _, p := range over {
		lines = append(lines, fmt.Sprintf("member log entry %d (%s, %s) is unknown to this version: passed over, it changes nobody's access", p.N, p.Op, p.At))
	}
	if stop != nil {
		err = fmt.Errorf("member log entry %d (%s, %s) was made by a newer nfltr and must be understood: this machine lets nobody in by it or what follows. Next: nfltr update", stop.N, stop.Op, stop.At)
	}
	return lines, err
}
