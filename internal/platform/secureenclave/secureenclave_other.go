// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !darwin && !nfltr_fakeenclave

package secureenclave

func available() error                    { return ErrUnavailable }
func create(bool) ([]byte, []byte, error) { return nil, nil, ErrUnavailable }
func publicKey([]byte) ([]byte, error)    { return nil, ErrUnavailable }
func approve(string) (Approval, error)    { return nil, ErrUnavailable }
func refuseInTest() error                 { return nil }
