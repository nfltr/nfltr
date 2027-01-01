// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package secureenclave keeps a P-256 key in a Mac's Secure Enclave and
// signs with it after the user's presence (Touch ID, else the login
// password), through Security.framework without cgo (purego), so the
// release's CGO_ENABLED=0 darwin binary has it. The key never leaves the
// Enclave: what this package hands out is its reference, the Enclave's
// wrapped key (the bytes CryptoKit's SecureEnclave.P256 dataRepresentation
// is), which only the Enclave that made it can use. Other platforms have
// none (ErrUnavailable).
package secureenclave

import "errors"

var (
	// ErrUnavailable: this machine has no Secure Enclave nfltr can use.
	ErrUnavailable = errors.New("this machine has no Secure Enclave")
	// ErrCancelled: the user cancelled (or failed) Touch ID or the password.
	ErrCancelled = errors.New("the approval (Touch ID or the login password) was cancelled")
	// ErrNotHere: this Mac's Enclave does not hold the referenced key (made
	// on another Mac, or this one was erased or reinstalled).
	ErrNotHere = errors.New("this Mac's Secure Enclave does not hold the key")
	// ErrNoDesktop: the approval needs the Mac's logged-in desktop session
	// (over ssh there is none to show it in).
	ErrNoDesktop = errors.New("the approval needs this Mac's desktop session (Touch ID cannot be shown over ssh)")
	// ErrRealInTest: FakeEnv asks for the test binary's fake Enclave, and
	// this binary has the real one.
	ErrRealInTest = errors.New(FakeEnv + " is set (a test asks for the fake Secure Enclave) but this nfltr was built without the nfltr_fakeenclave tag, so it would use this Mac's real Secure Enclave; nothing was asked or changed. Build the test nfltr with: go build -mod=vendor -tags \"$(cat scripts/nfltr-test-tags)\" ./cmd/nfltr")
)

// FakeEnv set (to 1) asks a test build's fake Enclave for a software key
// (secureenclave_fake.go). A darwin build with the real Enclave refuses
// every use while it is set: a test env never gets the real one.
const FakeEnv = "NFLTR_TEST_FAKE_ENCLAVE"

// RefuseRealInTest is ErrRealInTest where this binary has the real Enclave
// and FakeEnv is set; nfltr's main exits with it before any command.
func RefuseRealInTest() error { return refuseInTest() }

// Approval is one user approval for a command's signatures (one
// LocalAuthentication context: one Touch ID however many it signs, until
// Close).
type Approval interface {
	Sign(ref, digest []byte) ([]byte, error) // ASN.1 ECDSA of a SHA-256 digest
	Close()
}

// Enclave is the Secure Enclave; its methods are the package's functions.
type Enclave struct{}

func (Enclave) Available() error { return available() }

// Create makes a new key needing the user's presence for every approval;
// it returns the key's reference and public key.
func (Enclave) Create() ([]byte, []byte, error) { return create(true) }

// PublicKey is the referenced key's public key (X9.63 uncompressed); no
// approval is asked.
func (Enclave) PublicKey(ref []byte) ([]byte, error) { return publicKey(ref) }

// Approve starts one approval; the first Sign asks it, showing reason.
func (Enclave) Approve(reason string) (Approval, error) { return approve(reason) }
