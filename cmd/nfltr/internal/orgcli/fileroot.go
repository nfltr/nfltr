// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/term"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
)

// The file root:
// the root primary for owners without a Mac, the same P-256 key as the
// Secure Enclave's, kept in <org dir>/root-<label>.key (0600) under a
// passphrase asked on every signature, as Touch ID is. A copy of the file
// and the passphrase together can sign.
const (
	rootFileVersion = "nfltr-org-root-v1" // argon2id t=3 m=64 MiB p=4, AES-256-GCM
	minPassphrase   = 12
	newPassphrase   = "New passphrase" // how the prompt for one begins
)

// errPassphrase is a passphraseErr: a passphrase that is wrong, too short or
// not the same twice.
var errPassphrase = errors.New("passphrase")

type passphraseErr string

func (e passphraseErr) Error() string        { return string(e) }
func (e passphraseErr) Is(target error) bool { return target == errPassphrase }

// rootFile is the file's JSON. The public key is in clear, so opening the
// root needs no passphrase; the sealed key is bound to it and the version.
type rootFile struct {
	Version   string `json:"v"`
	PublicKey []byte `json:"public_key"` // PKIX DER
	Salt      []byte `json:"salt"`
	Sealed    []byte `json:"sealed"` // nonce || AES-256-GCM(PKCS#8 of the key)
}

type fileRoot struct {
	dir        string
	passphrase func(prompt string) ([]byte, error) // the terminal; tests answer it
}

func (r fileRoot) path(label string) (string, error) { return rootPath(r.dir, label, ".key") }

// rootPath is the root primary's file in dir: root-<label><ext>.
func rootPath(dir, label, ext string) (string, error) {
	if label == "" || strings.ContainsAny(label, `/\:`) || strings.HasPrefix(label, ".") {
		return "", fmt.Errorf("--key-label %q: not a file name", label)
	}
	return filepath.Join(dir, "root-"+label+ext), nil
}

func (r fileRoot) Create(label, summary string) (crypto.Signer, error) {
	path, err := r.path(label)
	if err != nil {
		return nil, err
	}
	pass, err := r.passphrase(fmt.Sprintf(newPassphrase+" of the organisation root (%s, at least %d characters): ", path, minPassphrase))
	if nt := (noTerminal{}); errors.As(err, &nt) && !orgissuer.Exists(r.dir) {
		return nil, fmt.Errorf("%w: run it at a terminal: nfltr org init; nothing was made", err)
	}
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	if len(pass) < minPassphrase {
		return nil, passphraseErr(fmt.Sprintf("the passphrase has fewer than %d characters", minPassphrase))
	}
	again, err := r.passphrase("The passphrase again: ")
	if err != nil {
		return nil, err
	}
	defer clear(again)
	if subtle.ConstantTimeCompare(pass, again) != 1 {
		return nil, passphraseErr("the passphrases differ")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	data, err := sealRoot(key, pass)
	if err != nil {
		return nil, err
	}
	if err := atomicfile.WriteNew(path, data, 0o600); err != nil {
		return nil, fmt.Errorf("the root file: %w", err)
	}
	// The new key signs what the command that made it signs with it, under
	// the passphrase just typed twice (nfltr org init and rotate ask it
	// twice, not four times).
	return &fileBatch{fileSigner: &fileSigner{r: r, path: path, pub: &key.PublicKey, summary: summary}, key: key, left: createSignatures}, nil
}

// createSignatures is how many signatures a new root makes in the command
// that made it: init's own certificate, its issuer's, the member log's
// genesis, its owner and the code of this machine's join, the
// bind to the relay account (rotate makes four at most),
// the member log's first checkpoint and this machine's
// delegation as its admin, and the default access rule (defaultRule).
const createSignatures = 9

func (r fileRoot) Open(label string, want crypto.PublicKey, summary string) (crypto.Signer, error) {
	path, err := r.path(label)
	if err != nil {
		return nil, err
	}
	_, pub, err := readRootFile(path)
	if err != nil {
		return nil, err
	}
	if !pub.Equal(want) {
		return nil, fmt.Errorf("%s is not the organisation's root", path)
	}
	return &fileSigner{r: r, path: path, pub: pub, summary: summary}, nil
}

// fileSigner reads the file and asks the passphrase on every signature.
type fileSigner struct {
	r       fileRoot
	path    string
	pub     *ecdsa.PublicKey
	summary string
}

func (s *fileSigner) Public() crypto.PublicKey { return s.pub }

func (s *fileSigner) Sign(rnd io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 {
		return nil, fmt.Errorf("the file root signs with SHA-256, not %v", opts.HashFunc())
	}
	key, err := s.key()
	if err != nil {
		return nil, err
	}
	return ecdsa.SignASN1(rnd, key, digest)
}

// key is the root's private key, after the passphrase.
func (s *fileSigner) key() (*ecdsa.PrivateKey, error) {
	f, pub, err := readRootFile(s.path)
	if err != nil {
		return nil, err
	}
	if !pub.Equal(s.pub) {
		return nil, fmt.Errorf("%s changed: it is not the organisation's root; nothing was signed", s.path)
	}
	pass, err := s.r.passphrase(rootPrompt(s.summary))
	if nt := (noTerminal{}); errors.As(err, &nt) {
		return nil, fmt.Errorf("%w: run it in a terminal (or over ssh -t); nothing was signed", err)
	}
	if err != nil {
		return nil, fmt.Errorf("%w; nothing was signed", err)
	}
	defer clear(pass)
	return openRoot(f, pub, pass)
}

// rootPrompt is the file root's passphrase prompt for a signature of
// summary: a question (access allow's) is asked as it is.
func rootPrompt(summary string) string {
	if strings.HasSuffix(summary, "?") {
		return summary + " Passphrase: "
	}
	return "Passphrase of the organisation root, to " + summary + ": "
}

func (r fileRoot) OpenBatch(label string, want crypto.PublicKey, summary string, n int) (batchSigner, error) {
	s, err := r.Open(label, want, summary)
	if err != nil {
		return nil, err
	}
	return &fileBatch{fileSigner: s.(*fileSigner), left: n}, nil
}

// fileBatch asks the passphrase once, at its first signature or before
// (Approve), and keeps
// the key for at most n signatures, until Close.
type fileBatch struct {
	*fileSigner
	key  *ecdsa.PrivateKey
	left int
}

// Approve asks the passphrase now, not at the first signature.
func (b *fileBatch) Approve() (err error) {
	if b.key == nil {
		b.key, err = b.fileSigner.key()
	}
	return err
}

func (b *fileBatch) Sign(rnd io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 {
		return nil, fmt.Errorf("the file root signs with SHA-256, not %v", opts.HashFunc())
	}
	if b.left <= 0 {
		return nil, errors.New("the root was opened for fewer signatures; nothing was signed")
	}
	if err := b.Approve(); err != nil {
		return nil, err
	}
	b.left--
	return ecdsa.SignASN1(rnd, b.key, digest)
}

func (b *fileBatch) Close() error {
	b.key, b.left = nil, 0
	return nil
}

func rootAEAD(pass, salt []byte) (cipher.AEAD, error) {
	kek := argon2.IDKey(pass, salt, 3, 64<<10, 4, 32)
	defer clear(kek)
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func sealRoot(key *ecdsa.PrivateKey, pass []byte) ([]byte, error) {
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	f := rootFile{Version: rootFileVersion, PublicKey: pub, Salt: make([]byte, 16)}
	if _, err := rand.Read(f.Salt); err != nil {
		return nil, err
	}
	aead, err := rootAEAD(pass, f.Salt)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	f.Sealed = aead.Seal(nonce, nonce, der, []byte(f.Version+"\x00"+string(pub)))
	return json.Marshal(f)
}

func openRoot(f rootFile, pub *ecdsa.PublicKey, pass []byte) (*ecdsa.PrivateKey, error) {
	aead, err := rootAEAD(pass, f.Salt)
	if err != nil {
		return nil, err
	}
	n := aead.NonceSize()
	if len(f.Sealed) < n {
		return nil, errors.New("the root file is damaged; nothing was signed")
	}
	der, err := aead.Open(nil, f.Sealed[:n], f.Sealed[n:], []byte(f.Version+"\x00"+string(f.PublicKey)))
	if err != nil {
		return nil, passphraseErr("wrong passphrase (or a damaged root file); nothing was signed")
	}
	defer clear(der)
	k, err := x509.ParsePKCS8PrivateKey(der)
	key, ok := k.(*ecdsa.PrivateKey)
	if err != nil || !ok || !key.PublicKey.Equal(pub) {
		return nil, errors.New("the root file's key is not its public key; nothing was signed")
	}
	return key, nil
}

// readRootFile reads the file through one descriptor, refusing one other
// users can read (Windows: its ACL, which Go's mode does not show).
func readRootFile(path string) (rootFile, *ecdsa.PublicKey, error) {
	var f rootFile
	fd, err := os.Open(path) // #nosec G304 -- the organisation's own root file in its directory
	if err != nil {
		return f, nil, fmt.Errorf("the root file: %w", err)
	}
	defer fd.Close()
	fi, err := fd.Stat()
	if err != nil {
		return f, nil, err
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return f, nil, fmt.Errorf("%s: mode %v, want 0600; nothing was signed", path, fi.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(fd, 64<<10))
	if err != nil {
		return f, nil, err
	}
	if err := json.Unmarshal(data, &f); err != nil || f.Version != rootFileVersion || len(f.Salt) != 16 {
		return f, nil, fmt.Errorf("%s is not an %s root file", path, rootFileVersion)
	}
	p, err := x509.ParsePKIXPublicKey(f.PublicKey)
	pub, ok := p.(*ecdsa.PublicKey)
	if err != nil || !ok || pub.Curve != elliptic.P256() {
		return f, nil, fmt.Errorf("%s holds no P-256 public key", path)
	}
	return f, pub, nil
}

// ttyPassphrase asks on this process's terminal, never stdin (rotate reads
// the recovery key there), argv or env.
func ttyPassphrase(stderr io.Writer) func(string) ([]byte, error) {
	return ttyRead(stderr, "the file root's passphrase")
}

// defaultTTYName is this process's terminal; ttyName is it but in tests.
var (
	defaultTTYName = map[bool]string{true: "CONIN$", false: "/dev/tty"}[runtime.GOOS == "windows"]
	ttyName        = defaultTTYName
)

// noTerminal is ttyRead's refusal when no terminal is attached.
type noTerminal struct{ error }

func (e noTerminal) Unwrap() error { return e.error }

// terminalAttached is ttyRead's refusal, asked before a command changes
// anything (nil: a terminal is attached).
func terminalAttached(what string) error {
	tty, err := os.OpenFile(ttyName, os.O_RDWR, 0)
	if err != nil {
		return noTerminal{fmt.Errorf("%s is read from a terminal, and none is attached: %w", what, err)}
	}
	return tty.Close()
}

// ttyRead reads what (a passphrase, an invite) at the terminal, not echoed.
func ttyRead(stderr io.Writer, what string) func(string) ([]byte, error) {
	return func(prompt string) ([]byte, error) {
		tty, err := os.OpenFile(ttyName, os.O_RDWR, 0)
		if err != nil {
			return nil, noTerminal{fmt.Errorf("%s is read from a terminal, and none is attached: %w", what, err)}
		}
		defer tty.Close()
		fmt.Fprint(stderr, prompt)
		p, err := term.ReadPassword(int(tty.Fd())) // #nosec G115 -- a file descriptor
		fmt.Fprintln(stderr)
		if err == nil && len(p) == 0 {
			err = errors.New("nothing was entered for " + what)
		}
		return p, err
	}
}
