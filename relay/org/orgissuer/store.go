// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package orgissuer is the organisation issuer's directory on the owner's
// machine: its audit log
// (the issuer's only state, replayed by orgpki.Open), its key and its
// newest CRL, under one file lock for every act. `nfltr org`, the
// issuer's mailbox service (Serve) and an account-revocation tie-in
// (RevokeMachines) all go through it.
package orgissuer

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/internal/orgfiles"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// The files of the issuer's directory, and the PEM kinds of its keys.
const (
	LogFile        = "audit.jsonl"
	MemberLogFile  = "log.jsonl"  // the member log the issuer sequences (orgpki.TakeMemberLog), 0600
	CheckpointFile = "checkpoint" // the newest checkpoint of the member log the issuer carries (orgpki.TakeCheckpoint), 0600
	IssuerKeyFile  = "issuer.key"
	CRLFile        = "crl.der"
	IssuersFile    = "issuers.crl"        // the root's CRL of issuers (orgpki.SignIssuerCRL), once the owner revoked an issuer
	KRLFile        = "revoked-hosts.krl"  // the CRL's OpenSSH KRL (orgpki.HostKRL), 0644
	SignedFile     = "signed-issuers.pem" // issuer certificates the root here signed for an issuer elsewhere (KeepSigned)
	// RedateKeyFile is the hosted issuer's re-date key (PKCS #8 PEM,
	// 0600): the organisation is hosted once it exists (nfltr org
	// delegate makes it), so every leaf carries its entry salt
	// (orgpki.Issuer.SetHosted).
	RedateKeyFile = "hosted-redate.key"
	// VersionFile is the last version the root here signed for the
	// hosted signer (relay orghosted.SignedDelegation, JSON, 0600): the next
	// one's number is above its own, and a re-date extends it.
	VersionFile = "hosted-version.json"
	// RecoverySafeFile exists once the owner answered that both recovery
	// keys are in a safe place off this machine (nfltr org init), 0600.
	RecoverySafeFile = "recovery-safe"
	PEMIssuer        = "NFLTR ORG ISSUER KEY"
	PEMRecovery      = "NFLTR ORG RECOVERY KEY"
)

// Dir is the issuer's directory under nfltr's config directory.
func Dir(configDir string) string { return filepath.Join(configDir, "org") }

// Store is the issuer's directory, locked.
type Store struct {
	dir    string
	unlock func()
}

// Lock takes the directory's lock (creating it), waiting for another
// holder.
func Lock(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
		return nil, err
	}
	return LockExisting(dir)
}

// LockExisting is Lock of a directory that must be there, else
// ErrNoOrganisation: for a program that only serves or reads one. The
// daemon runs on while nfltr join moves the directory of an organisation
// of one away, and to make it again would be in that join's way.
func LockExisting(dir string) (*Store, error) {
	unlock, err := orgfiles.Lock(filepath.Join(dir, "lock"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoOrganisation
	}
	if err != nil {
		return nil, err
	}
	return &Store{dir: dir, unlock: unlock}, nil
}

// Unlock releases the lock.
func (s *Store) Unlock() { s.unlock() }

// Path is a file of the directory.
func (s *Store) Path(name string) string { return filepath.Join(s.dir, name) }

// Exists reports whether the directory holds an organisation.
func Exists(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, LogFile))
	return err == nil
}

// ErrNoOrganisation: the directory holds no organisation's log. A member
// machine's holds none either (its enrolment is in org/machine).
var ErrNoOrganisation = errors.New("no organisation on this machine: nfltr org init")

// Lines is the audit log's lines.
func (s *Store) Lines() ([][]byte, error) {
	f, err := os.Open(s.Path(LogFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoOrganisation
	}
	if err != nil {
		return nil, err
	}
	return readLines(f)
}

// MemberLines is the member log's lines (MemberLogFile): none before the
// root's genesis.
func (s *Store) MemberLines() ([][]byte, error) {
	f, err := os.Open(s.Path(MemberLogFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return readLines(f)
}

// MemberSink appends one member-log line and syncs it before the issuer
// acts on it; the line that creates the file syncs the directory too, so
// the file's entry survives a machine crash.
func (s *Store) MemberSink(line []byte) error { return s.memberSink(line, orgfiles.SyncDir) }

// memberSink is MemberSink with syncDir, the directory's fsync (a test
// fails it).
func (s *Store) memberSink(line []byte, syncDir func(string) error) error {
	path := s.Path(MemberLogFile)
	_, statErr := os.Stat(path)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) // #nosec G304 -- the issuer's own member log in its directory
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err == nil && errors.Is(statErr, os.ErrNotExist) {
		err = syncDir(filepath.Dir(path))
	}
	return err
}

func readLines(f *os.File) ([][]byte, error) {
	defer f.Close()
	var out [][]byte
	// A line of any length: a log an issuer wrote, it reads again at its
	// next start (a refusal was logged whole before orgpki bounded it).
	for r := bufio.NewReaderSize(f, 64<<10); ; {
		line, err := r.ReadBytes('\n')
		if line = bytes.TrimRight(line, "\r\n"); len(bytes.TrimSpace(line)) > 0 {
			out = append(out, line)
		}
		if errors.Is(err, io.EOF) {
			return out, nil
		} else if err != nil {
			return out, err
		}
	}
}

// Sink appends one line and syncs it before the issuer acts on it.
func (s *Store) Sink(line []byte) error {
	f, err := os.OpenFile(s.Path(LogFile), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// WriteKey writes an Ed25519 key as PKCS#8 PEM of kind, 0600; fresh: never
// over a file.
func WriteKey(path, kind string, key ed25519.PrivateKey, fresh bool) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	data := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
	if fresh {
		return orgfiles.WriteNew(path, data, 0o600)
	}
	return orgfiles.Write(path, data, 0o600)
}

// ReadKey parses WriteKey's PEM of kind.
func ReadKey(data []byte, kind string) (ed25519.PrivateKey, error) {
	b, _ := pem.Decode(data)
	if b == nil || b.Type != kind {
		return nil, fmt.Errorf("not a %s", strings.ToLower(kind))
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	ek, ok := k.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, fmt.Errorf("not an Ed25519 %s", strings.ToLower(kind))
	}
	return ek, nil
}

// Open replays the log under the issuer's key. A rotation that stopped
// after its log lines left the new key in issuer.key.new: taken here when
// it is the one the log names. A log that ends in a move's fence is
// orgpki.ErrMoved: this machine's issuer acts no more (bundle.go).
func (s *Store) Open() (*orgpki.Issuer, error) {
	iss, err := s.open()
	if err == nil && iss.Moved() != "" {
		err = fmt.Errorf("%w (fenced for receive key %s): this machine's copy is a tombstone; nfltr org status on the new machine", orgpki.ErrMoved, iss.Moved())
	}
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(s.Path(RedateKeyFile)); err == nil {
		iss.SetHosted(true)
	}
	iss.SetHost(s.host())
	if RootHere(s.dir) {
		safe := RecoverySafe(s.dir)
		iss.SetRecoverySafe(&safe)
	}
	return iss, nil
}

// RootHere reports whether dir holds the organisation's root (its key
// file or its Secure Enclave reference): its owner's machine, not one the
// issuer alone moved to.
func RootHere(dir string) bool {
	for _, ext := range []string{".key", ".enclave"} {
		if m, _ := filepath.Glob(filepath.Join(dir, "root-*"+ext)); len(m) > 0 {
			return true
		}
	}
	return false
}

// RecoverySafe reports whether the owner answered that the recovery keys
// of the organisation in dir are safe (RecoverySafeFile).
func RecoverySafe(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, RecoverySafeFile))
	return err == nil
}

// host is the machine s is on, by its own files: its organisation
// certificate's name and, beside s's directory, its relay machine id.
func (s *Store) host() (h orgpki.StatusHost) {
	if data, err := os.ReadFile(s.Path(filepath.Join("machine", orgid.CertFile))); err == nil { // #nosec G304 -- this machine's own certificate
		if b, _ := pem.Decode(data); b != nil {
			if c, err := x509.ParseCertificate(b.Bytes); err == nil {
				h.Name = c.Subject.CommonName
			}
		}
	}
	if m, err := machinecert.Load(filepath.Dir(s.dir)); err == nil {
		h.MachineID = m.MachineID
	}
	return h
}

func (s *Store) open() (*orgpki.Issuer, error) {
	lines, err := s.Lines()
	if err != nil {
		return nil, err
	}
	if e, ok := lastEntry(lines); ok && e.Act == orgpki.ActMoved {
		if _, err := os.Stat(s.Path(IssuerKeyFile)); errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w (fenced for receive key %s; its keys deleted by nfltr org move finish)", orgpki.ErrMoved, e.Key)
		}
	}
	var errs []error
	for _, name := range []string{IssuerKeyFile, IssuerKeyFile + ".new"} {
		data, err := os.ReadFile(s.Path(name)) // #nosec G304 -- the issuer's own files in its config directory
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		key, err := ReadKey(data, PEMIssuer)
		if err != nil {
			return nil, err
		}
		iss, err := orgpki.Open(lines, key, s.Sink)
		if err == nil {
			err = s.takeMembers(iss)
		}
		if err == nil && name != IssuerKeyFile {
			err = os.Rename(s.Path(name), s.Path(IssuerKeyFile))
		}
		if err == nil {
			return iss, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(append(errs, errors.New("no issuer key that the log names"))...)
}

// takeMembers hands the issuer its member log and its sink.
func (s *Store) takeMembers(iss *orgpki.Issuer) error {
	lines, err := s.MemberLines()
	if err != nil {
		return err
	}
	if err := iss.TakeMemberLog(lines, s.MemberSink); err != nil {
		return err
	}
	if cp, err := os.ReadFile(s.Path(CheckpointFile)); err == nil {
		_, _ = iss.TakeCheckpoint(cp) // one its log no longer supports is not carried
	}
	return nil
}

// WriteCheckpoint keeps line, the checkpoint the issuer carries
// (orgpki.Issuer.TakeCheckpoint took it).
func (s *Store) WriteCheckpoint(line []byte) error {
	return orgfiles.Write(s.Path(CheckpointFile), line, 0o600)
}

// WriteCRL keeps der, signed by issuer, as the issuer's newest CRL, and
// its OpenSSH KRL beside it (KRLFile: this machine's ssh RevokedHostKeys).
func (s *Store) WriteCRL(der []byte, issuer *x509.Certificate) error {
	if err := orgfiles.Write(s.Path(CRLFile), der, 0o600); err != nil {
		return err
	}
	return s.writeKRL(der, issuer)
}

func (s *Store) writeKRL(der []byte, issuer *x509.Certificate) error {
	k, err := orgpki.HostKRL(der, issuer)
	if err != nil {
		return err
	}
	return orgfiles.Write(s.Path(KRLFile), k, 0o644) // #nosec G306 -- a KRL is public, read by ssh
}

// KRL is the path of the KRL of the issuer's newest CRL, written first when
// missing (ssh refuses every host when its RevokedHostKeys file is).
func (s *Store) KRL(issuer *x509.Certificate) (string, error) {
	if _, err := os.Stat(s.Path(KRLFile)); err == nil {
		return s.Path(KRLFile), nil
	}
	der, err := s.ReadCRL()
	if err == nil && der == nil {
		err = errors.New("the issuer has signed no CRL yet: run nfltr daemon install (or nfltr up) on this machine")
	}
	if err == nil {
		err = s.writeKRL(der, issuer)
	}
	return s.Path(KRLFile), err
}

// ReadCRL is the newest CRL written, nil when none.
func (s *Store) ReadCRL() ([]byte, error) {
	der, err := os.ReadFile(s.Path(CRLFile)) // #nosec G304 -- the issuer's own file
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return der, err
}

// ReadIssuers is the root's CRL of issuers kept, nil when none.
func (s *Store) ReadIssuers() ([]byte, error) {
	der, err := os.ReadFile(s.Path(IssuersFile)) // #nosec G304 -- the issuer's own file
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return der, err
}

// WriteIssuers keeps der, the root's CRL of issuers
// (orgpki.SignIssuerCRL); Serve publishes it with the root.
func (s *Store) WriteIssuers(der []byte) error {
	return orgfiles.Write(s.Path(IssuersFile), der, 0o600)
}

// TakeIssuers keeps der, a CRL of issuers root signed (a remote renewal's
// answer carries the one the root re-signed: orgpki.IssuerRenewal), when
// it is newer than the one held; an older or equal one changes nothing.
func (s *Store) TakeIssuers(root *x509.Certificate, der []byte) error {
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return fmt.Errorf("CRL of issuers: %w", err)
	}
	if err := crl.CheckSignatureFrom(root); err != nil {
		return fmt.Errorf("CRL of issuers: not the root's: %w", err)
	}
	if crl.Number == nil {
		return errors.New("CRL of issuers: no number")
	}
	held, err := s.ReadIssuers()
	if err != nil {
		return err
	}
	if held != nil {
		h, err := x509.ParseRevocationList(held)
		if err == nil && h.Number != nil && h.Number.Cmp(crl.Number) >= 0 {
			return nil
		}
	}
	return s.WriteIssuers(der)
}

// KeepSigned records an issuer certificate the root on this machine
// signed for an issuer elsewhere (`nfltr org issuer sign`: a remote
// renewal, which this machine's log does not record), so the root's
// revocation of that issuer lists it too (spec/orgmove/OrgHosted.tla
// Renew, mutant sign-forgets) and the next renewal is compared with it
// (LastSigned).
func (s *Store) KeepSigned(der []byte) error {
	old, err := os.ReadFile(s.Path(SignedFile)) // #nosec G304 -- the issuer's own file
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return orgfiles.Write(s.Path(SignedFile), append(old, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...), 0o600)
}

// signedBegin starts each entry KeepSigned writes.
const signedBegin = "-----BEGIN CERTIFICATE-----"

// signedEntries is SignedFile's entries as they stand, oldest first: the
// DER of each, nil for what is no whole PEM certificate. The file is split
// at each entry's first line, so one that was cut does not take the next
// with it (pem.Decode alone reads on to the next END line).
func (s *Store) signedEntries() ([][]byte, error) {
	data, err := os.ReadFile(s.Path(SignedFile)) // #nosec G304 -- the issuer's own file
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ders [][]byte
	for i, part := range strings.Split(string(data), signedBegin) {
		if i == 0 {
			if strings.TrimSpace(part) != "" { // before the first entry
				ders = append(ders, nil)
			}
			continue
		}
		b, rest := pem.Decode([]byte(signedBegin + part))
		if b == nil {
			ders = append(ders, nil)
			continue
		}
		ders = append(ders, b.Bytes)
		if len(bytes.TrimSpace(rest)) > 0 {
			ders = append(ders, nil)
		}
	}
	return ders, nil
}

// Signed is the issuer certificates KeepSigned recorded, oldest first.
func (s *Store) Signed() ([]*x509.Certificate, error) {
	ders, err := s.signedEntries()
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for _, der := range ders {
		if der == nil {
			continue
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", SignedFile, err)
		}
		certs = append(certs, c)
	}
	return certs, nil
}

// ErrSignedDamaged: SignedFile cannot say which certificate the root signed
// last.
var ErrSignedDamaged = errors.New("an entry after the last one the root's signature checks on was changed or cut, or another root signed it")

// LastSigned is the newest certificate p's root signed for p's issuer key:
// SignedFile's, or the log's (p.Issuer) when that is newer or the file
// holds none (spec/orgmove/OrgRenew.tla Newest). An entry counts only when
// the root's signature on it checks. One that does not, after the last that
// does, may have been the newest: ErrSignedDamaged, with the newest known
// (Unsure). An entry a former root of this machine's log signed is no
// damage: a rotation leaves it there.
func (s *Store) LastSigned(p orgpki.Pins) (*x509.Certificate, error) {
	ders, err := s.signedEntries()
	if err != nil {
		return nil, err
	}
	if len(ders) == 0 {
		return p.Issuer, nil
	}
	lines, err := s.Lines()
	if err != nil {
		return nil, err
	}
	roots, err := orgpki.RootCerts(lines)
	if err != nil {
		return nil, err
	}
	key := orgid.KeyFingerprint(p.Issuer.PublicKey)
	last, damaged := p.Issuer, false
	for _, der := range ders { // each entry, whole or not
		c, err := x509.ParseCertificate(der)
		switch {
		case err == nil && c.CheckSignatureFrom(p.Root) == nil:
			if orgid.KeyFingerprint(c.PublicKey) != key {
				continue // another issuer's
			}
			damaged = false // older than this one
			if !c.NotAfter.Before(last.NotAfter) {
				last = c
			}
		case err == nil && slices.ContainsFunc(roots, func(r *x509.Certificate) bool { return c.CheckSignatureFrom(r) == nil }):
		default:
			damaged = true
		}
	}
	if damaged {
		return last, ErrSignedDamaged
	}
	return last, nil
}

// RevokeMachines revokes, in the issuer of directory dir, every name
// whose certificates carry one of the machine ids (an account's revoked
// machines: one revoke there reaches the organisation too), and writes
// the CRL that
// lists them; Serve publishes it. No organisation in dir, or no such
// name: nothing. It returns the names it revoked.
func RevokeMachines(dir string, ids []string, now time.Time) ([]string, error) {
	if !Exists(dir) || len(ids) == 0 {
		return nil, nil
	}
	s, err := Lock(dir)
	if err != nil {
		return nil, err
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, id := range ids {
		if name := iss.NameOfMachine(id); name != "" {
			if err := iss.Revoke(name, now); err != nil {
				return names, err
			}
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	crl, err := iss.CRL(now)
	if err != nil {
		return names, err
	}
	return names, s.WriteCRL(crl, iss.Cert())
}
