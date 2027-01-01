// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package steps is how nfltr login --json and nfltr org init --json talk to
// the program that runs them (Ferryit for computers): one JSON object a line
// on standard output, and for each that asks one a line on standard input. A
// question can carry a secret (the recovery words) and an answer one (the
// passphrase), so neither is ever written elsewhere.
package steps

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"syscall"
)

// InitMarker is the file in the organisation's directory that is there while an
// nfltr org init has not finished: run again, it does.
const InitMarker = "init-in-progress"

// What a Line asks for.
const (
	AskNewPassphrase = "new-passphrase" // a passphrase for the new root, of Min characters at least
	AskPassphrase    = "passphrase"     // the root's
	AskRecovery      = "recovery"       // the words at Key.Check of each of Keys, once they are off this machine
	AskRecoveryGone  = "recovery-gone"  // a yes: the recovery keys, no more on this machine, are in a safe place
)

// How a command ends short of its end (Line.Error).
const (
	Cancelled  = "cancelled"  // the person, or the program that asked: it closed standard input
	Timeout    = "timeout"    // the browser did not come back
	Refused    = "refused"    // the relay or the browser said no
	Offline    = "offline"    // the relay was not reached
	Disk       = "disk"       // a file could not be written
	OtherOrg   = "other-org"  // the account has an organisation, on another machine
	OtherOwner = "owner"      // somebody else's organisation is signed out on this machine
	Passphrase = "passphrase" // wrong, too short, or not the same twice
	Failed     = "failed"     // anything else: Text says it
)

// Line is one line a command writes.
type Line struct {
	// Step is what happens now: "browser" (URL opened there), "organisation".
	Step string `json:"step,omitempty"`
	// URL is the sign-in's address. It holds a one-time state: not for a log.
	URL         string `json:"url,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"` // the browser's page names the same

	Ask   string `json:"ask,omitempty"`
	Min   int    `json:"min,omitempty"`
	Keys  []Key  `json:"keys,omitempty"`
	Wrong bool   `json:"wrong,omitempty"` // the answer before was not right: asked again

	Done  bool   `json:"done,omitempty"`
	Later bool   `json:"later,omitempty"` // done, but the recovery keys are not put away
	Error string `json:"error,omitempty"`
	Text  string `json:"text,omitempty"` // the error, for a person
}

// Key is a recovery key to put away.
type Key struct {
	N     int    `json:"n"`
	Words string `json:"words"`
	PEM   string `json:"pem"`
	Check []int  `json:"check"` // the places, from 1, of the words to type back
}

// Answer is one line a command reads.
type Answer struct {
	Secret string     `json:"secret,omitempty"`
	Words  [][]string `json:"words,omitempty"` // for each of Keys, those at Check
	Yes    bool       `json:"yes,omitempty"`
	Later  bool       `json:"later,omitempty"`
}

// Talk writes lines to out and reads answers from in.
type Talk struct {
	out *json.Encoder
	in  *bufio.Reader
}

func New(in io.Reader, out io.Writer) *Talk {
	return &Talk{out: json.NewEncoder(out), in: bufio.NewReader(in)}
}

// Say writes l.
func (t *Talk) Say(l Line) error { return t.out.Encode(l) }

// Ask writes l and reads its answer.
func (t *Talk) Ask(l Line) (Answer, error) {
	var a Answer
	if err := t.Say(l); err != nil {
		return a, err
	}
	b, err := t.in.ReadBytes('\n')
	if err != nil {
		return a, Error(Cancelled, errors.New("no answer: standard input ended"))
	}
	defer clear(b)
	if json.Unmarshal(b, &a) != nil { // its own error could quote a secret
		return a, errors.New("the answer is no JSON object on one line")
	}
	return a, nil
}

// End says how the command ended, err nil or not.
func (t *Talk) End(l Line, err error) {
	if err != nil {
		l = Line{Error: CodeOf(err), Text: err.Error()}
	} else {
		l.Done = true
	}
	_ = t.Say(l)
}

type coded struct {
	code string
	error
}

func (c coded) Unwrap() error { return c.error }

// Error is err, which ends a command as code.
func Error(code string, err error) error { return coded{code, err} }

// CodeOf is the word for err.
func CodeOf(err error) string {
	var c coded
	var ue *url.Error
	var ne net.Error
	switch {
	case errors.As(err, &c):
		return c.code
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EROFS), errors.Is(err, syscall.EACCES):
		return Disk
	case errors.As(err, &ue), errors.As(err, &ne):
		return Offline
	}
	return Failed
}
