// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/internal/platform/secureenclave"
)

// The Secure Enclave root: on a
// Mac with an Enclave, the root primary is a P-256 key made in it and never
// out of it; <org dir>/root-<label>.enclave holds its public key and the
// Enclave's wrapped key (its reference: only that Mac's Enclave can use
// it), never a private key. Every signature asks Touch ID (or the login
// password where there is no sensor); a batch asks once for its
// signatures. Other machines have the file root (fileroot.go).
const enclaveFileVersion = "nfltr-org-root-se-v1"

type enclaveFile struct {
	Version   string `json:"v"`
	PublicKey []byte `json:"public_key"` // PKIX DER
	KeyRef    []byte `json:"key_ref"`    // the Enclave's wrapped key, not a private key
}

// seBackend is the Secure Enclave (secureenclave.Enclave; tests a fake).
type seBackend interface {
	Available() error
	Create() (ref, pub []byte, err error)
	PublicKey(ref []byte) ([]byte, error)
	Approve(reason string) (secureenclave.Approval, error)
}

type enclave struct {
	dir string
	se  seBackend
}

// available: init's default root is the Enclave where there is one.
func (e enclave) available() error { return e.se.Available() }

func (e enclave) path(label string) (string, error) { return rootPath(e.dir, label, ".enclave") }

// errNoEnclave is an enclave root's use on a machine without the Enclave.
func errNoEnclave(err error) error {
	return fmt.Errorf("this organisation's root is in the Secure Enclave of its owner's Mac, and %v; nothing was signed. Run this on that Mac. If that Mac is lost, the two recovery keys make a new root here, a passphrase-protected file: nfltr org rotate --recovery-key-file FILE", err)
}

func (e enclave) Create(label, summary string) (crypto.Signer, error) {
	path, err := e.path(label)
	if err != nil {
		return nil, err
	}
	if err := e.se.Available(); err != nil {
		return nil, fmt.Errorf("%v, so it cannot keep the root; nothing was made. nfltr org init --root file keeps it in a passphrase-protected file", err)
	}
	if _, err := os.Lstat(path); err == nil {
		return nil, fmt.Errorf("%s exists; nothing was made (a root reference is never written over)", path)
	}
	ref, raw, err := e.se.Create()
	if err != nil {
		return nil, fmt.Errorf("the Secure Enclave made no key: %w; nothing was made", err)
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	if err != nil {
		return nil, fmt.Errorf("the Secure Enclave's key: %w", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(enclaveFile{Version: enclaveFileVersion, PublicKey: der, KeyRef: ref})
	if err != nil {
		return nil, err
	}
	if err := atomicfile.WriteNew(path, data, 0o600); err != nil {
		return nil, fmt.Errorf("the root reference: %w", err)
	}
	// One approval for the command's signatures, as the file root's
	// passphrase typed twice (createSignatures).
	return &enclaveBatch{enclaveSigner: &enclaveSigner{e: e, path: path, ref: ref, pub: pub, summary: summary}, left: createSignatures}, nil
}

func (e enclave) Open(label string, want crypto.PublicKey, summary string) (crypto.Signer, error) {
	if err := e.se.Available(); err != nil {
		return nil, errNoEnclave(err)
	}
	path, err := e.path(label)
	if err != nil {
		return nil, err
	}
	f, pub, err := readEnclaveFile(path)
	if err != nil {
		return nil, err
	}
	if !pub.Equal(want) {
		return nil, fmt.Errorf("%s is not the organisation's root", path)
	}
	return &enclaveSigner{e: e, path: path, ref: f.KeyRef, pub: pub, summary: summary}, nil
}

func (e enclave) OpenBatch(label string, want crypto.PublicKey, summary string, n int) (batchSigner, error) {
	s, err := e.Open(label, want, summary)
	if err != nil {
		return nil, err
	}
	return &enclaveBatch{enclaveSigner: s.(*enclaveSigner), left: n}, nil
}

func readEnclaveFile(path string) (enclaveFile, *ecdsa.PublicKey, error) {
	var f enclaveFile
	fd, err := os.Open(path) // #nosec G304 -- the organisation's own root reference in its directory
	if errors.Is(err, os.ErrNotExist) {
		return f, nil, fmt.Errorf("no Secure Enclave root reference at %s (deleted, or kept in the keychain by nfltr-approval-signer, which no release included); nothing was signed. The two recovery keys make a new root: nfltr org rotate --recovery-key-file FILE", path)
	}
	if err != nil {
		return f, nil, err
	}
	defer fd.Close()
	fi, err := fd.Stat()
	if err != nil {
		return f, nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return f, nil, fmt.Errorf("%s: mode %v, want 0600; nothing was signed", path, fi.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(fd, 64<<10))
	if err != nil {
		return f, nil, err
	}
	if err := json.Unmarshal(data, &f); err != nil || f.Version != enclaveFileVersion || len(f.KeyRef) == 0 {
		return f, nil, fmt.Errorf("%s is not an %s root reference", path, enclaveFileVersion)
	}
	p, err := x509.ParsePKIXPublicKey(f.PublicKey)
	pub, ok := p.(*ecdsa.PublicKey)
	if err != nil || !ok || pub.Curve != elliptic.P256() {
		return f, nil, fmt.Errorf("%s holds no P-256 public key", path)
	}
	return f, pub, nil
}

// enclaveSigner asks one approval per signature.
type enclaveSigner struct {
	e       enclave
	path    string
	ref     []byte
	pub     *ecdsa.PublicKey
	summary string
}

func (s *enclaveSigner) Public() crypto.PublicKey { return s.pub }

func (s *enclaveSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 {
		return nil, fmt.Errorf("the Secure Enclave root signs with SHA-256, not %v", opts.HashFunc())
	}
	a, err := s.e.se.Approve(approvalReason(s.summary))
	if err != nil {
		return nil, s.signErr(err)
	}
	defer a.Close()
	return s.sign(a, digest)
}

// sign signs digest under a and checks the signature is the root's.
func (s *enclaveSigner) sign(a secureenclave.Approval, digest []byte) ([]byte, error) {
	sig, err := a.Sign(s.ref, digest)
	if err != nil {
		return nil, s.signErr(err)
	}
	if !ecdsa.VerifyASN1(s.pub, digest, sig) {
		return nil, s.signErr(secureenclave.ErrNotHere)
	}
	return sig, nil
}

// signErr names the way on from a refused signature.
func (s *enclaveSigner) signErr(err error) error {
	switch {
	case errors.Is(err, secureenclave.ErrCancelled):
		return fmt.Errorf("%v; nothing was signed. Run the command again and approve it", err)
	case errors.Is(err, secureenclave.ErrNoDesktop):
		return fmt.Errorf("%v; nothing was signed. Run the command in a terminal on the Mac's own desktop", err)
	case errors.Is(err, secureenclave.ErrNotHere):
		return fmt.Errorf("%v: %s is the root of another Mac, or of this one before it was erased or reinstalled; nothing was signed. The two recovery keys make a new root here: nfltr org rotate --recovery-key-file FILE", err, s.path)
	case errors.Is(err, secureenclave.ErrUnavailable):
		return errNoEnclave(err)
	}
	return fmt.Errorf("%w; nothing was signed", err)
}

// approvalReason completes macOS's "nfltr is trying to ..." (a question,
// access allow's, is approved as it is).
func approvalReason(summary string) string {
	if strings.HasSuffix(summary, "?") {
		return "approve: " + summary
	}
	return summary
}

// enclaveBatch asks one approval, at its first signature, for at most n
// signatures, until Close.
type enclaveBatch struct {
	*enclaveSigner
	a    secureenclave.Approval
	left int
}

// Approve asks Touch ID now, not at the first signature.
func (b *enclaveBatch) Approve() error {
	if b.a == nil {
		a, err := b.e.se.Approve(approvalReason(b.summary))
		if err != nil {
			return b.signErr(err)
		}
		b.a = a
	}
	return nil
}

func (b *enclaveBatch) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 {
		return nil, fmt.Errorf("the Secure Enclave root signs with SHA-256, not %v", opts.HashFunc())
	}
	if b.left <= 0 {
		return nil, errors.New("the root was opened for fewer signatures; nothing was signed")
	}
	if err := b.Approve(); err != nil {
		return nil, err
	}
	sig, err := b.sign(b.a, digest)
	if err != nil {
		return nil, err
	}
	b.left--
	return sig, nil
}

// Close ends the approval: the batch signs no more.
func (b *enclaveBatch) Close() error {
	b.left = 0
	if b.a != nil {
		b.a.Close()
		b.a = nil
	}
	return nil
}
