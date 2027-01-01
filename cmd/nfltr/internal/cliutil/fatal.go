// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"errors"
	"strings"

	"github.com/nfltr/nfltr/relay/client/connend"
	"github.com/nfltr/nfltr/relay/client/machinecred"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
)

// FatalClass is why redialing cannot fix a connection error. The reconnect
// rule (docs/spec/failure-model.md): a long-lived connection loop redials
// with backoff on every error except these, so an error text nobody
// anticipated costs a retry, never the process. The list is closed: add a
// class only for an error that redialing provably cannot fix.
type FatalClass string

const (
	FatalAuth     FatalClass = "auth"     // the relay refused the credentials or the account's permission
	FatalVersion  FatalClass = "version"  // client generation or protocol version refused
	FatalConfig   FatalClass = "config"   // the flags, environment or request are invalid
	FatalReplaced FatalClass = "replaced" // another process took this agent id; redialing would evict it in turn
)

// FatalError is an error a connection loop must not redial. Its message says
// what to change.
type FatalError struct {
	Class FatalClass
	Err   error
}

func (e *FatalError) Error() string {
	if e.Err == nil {
		return e.Class.hint()
	}
	if e.Class == FatalAuth && errors.Is(e.Err, machinecred.ErrRefused) {
		return e.Err.Error() // names its way out, for the relay in use
	}
	if m := versionMessage(e); m != "" {
		return m
	}
	return e.Err.Error() + ": " + e.Class.hint()
}

func (e *FatalError) Unwrap() error { return e.Err }

func (c FatalClass) hint() string {
	switch c {
	case FatalAuth:
		return "the relay refused this machine (revoked, or off for more than 90 days: `nfltr login`), or the account may not use this agent id"
	case FatalVersion:
		return "this nfltr and the relay are of different releases: run `nfltr update` (this nfltr too old) or update the relay (the relay too old)"
	case FatalConfig:
		return "invalid configuration; fix the flags or environment named above and start again"
	case FatalReplaced:
		return "another connection joined with the same agent id and replaced this one; run one process per id"
	}
	return string(c)
}

// Version refusals in plain words, which say which side
// to update.
const (
	ClientTooOldMessage = "this nfltr is too old for the service: nfltr update"
	RelayTooOldMessage  = "the relay is too old for this nfltr: update the relay (a relay you run: install the release matching this nfltr)"
)

// versionMessage is a version refusal's whole message, when the relay's
// refusal says which side is too old; "" otherwise.
func versionMessage(e *FatalError) string {
	if e.Class != FatalVersion {
		return ""
	}
	switch m := e.Err.Error(); {
	case strings.Contains(m, agentwire.ClientGenerationTooOld):
		return ClientTooOldMessage
	case strings.Contains(m, agentwire.RelayTooOld):
		return RelayTooOldMessage
	}
	return ""
}

// Fatal marks err as a class of error redialing cannot fix.
func Fatal(class FatalClass, err error) error { return &FatalError{Class: class, Err: err} }

// InvalidConfig marks err as invalid configuration: a connection loop's fn
// returns it for flags or environment that no redial will repair.
func InvalidConfig(err error) error { return Fatal(FatalConfig, err) }

// FatalClassOf reports whether err is one of the fatal classes: a typed
// FatalError first, then the relay's gRPC refusals as the relay SDK
// classifies them (connend.FatalClass, carried through wrapping).
// Anything else, text included, is not fatal.
func FatalClassOf(err error) (FatalClass, bool) {
	if fe, ok := errors.AsType[*FatalError](err); ok {
		return fe.Class, true
	}
	class, ok := sdkClasses[connend.FatalClass(err)]
	return class, ok
}

// sdkClasses names the relay SDK's fatal classes with this CLI's, whose
// hints say which nfltr flag or command to change.
var sdkClasses = map[connend.Fatal]FatalClass{
	connend.FatalAuth:     FatalAuth,
	connend.FatalVersion:  FatalVersion,
	connend.FatalConfig:   FatalConfig,
	connend.FatalReplaced: FatalReplaced,
}

// AsFatal returns err as a *FatalError carrying its class's actionable
// message when it is fatal, and nil otherwise.
func AsFatal(err error) error {
	if fe, ok := errors.AsType[*FatalError](err); ok {
		return fe
	}
	if class, ok := FatalClassOf(err); ok {
		return Fatal(class, err)
	}
	return nil
}
