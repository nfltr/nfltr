// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build nfltr_fakeenclave

package secureenclave

// The test binary's Enclave (nfltrtestbin builds nfltr with
// nfltr_fakeenclave; no release does): with NFLTR_TEST_FAKE_ENCLAVE=1 on a
// Mac it is a software key in its reference, each approval granted and
// printed to stderr for the journey to count; otherwise there is none, so
// tests on a Mac never ask a real Touch ID.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"os"
	"runtime"
)

func available() error {
	if runtime.GOOS != "darwin" || os.Getenv(FakeEnv) != "1" {
		return ErrUnavailable
	}
	return nil
}

func refuseInTest() error { return nil }

func create(bool) ([]byte, []byte, error) {
	if err := available(); err != nil {
		return nil, nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ref, err := k.Bytes()
	if err != nil {
		return nil, nil, err
	}
	pub, err := k.PublicKey.Bytes()
	return ref, pub, err
}

func key(ref []byte) (*ecdsa.PrivateKey, error) {
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), ref)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotHere, err)
	}
	return k, nil
}

func publicKey(ref []byte) ([]byte, error) {
	k, err := key(ref)
	if err != nil {
		return nil, err
	}
	return k.PublicKey.Bytes()
}

type fakeApproval struct{ reason string }

func approve(reason string) (Approval, error) {
	if err := available(); err != nil {
		return nil, err
	}
	return &fakeApproval{reason: reason}, nil
}

func (a *fakeApproval) Sign(ref, digest []byte) ([]byte, error) {
	k, err := key(ref)
	if err != nil {
		return nil, err
	}
	if a.reason != "" { // one line per approval, at its first signature
		fmt.Fprintf(os.Stderr, "fake Secure Enclave: approved: %s\n", a.reason)
		a.reason = ""
	}
	return ecdsa.SignASN1(rand.Reader, k, digest)
}

func (a *fakeApproval) Close() {}
