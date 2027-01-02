// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package pairup is nfltr up on a computer in no organisation: it shows a
// pairing QR, runs the computer's side of the pair records (relay-core
// core/pair: OFFER, one COMMIT, a signed REVEAL, the BUNDLE), and redeems
// the phone's pair entry by relay org/orgenrol.JoinByPair: the entry the
// bundle names, in the member log pinned to the committed root, of this
// session and this Ed25519 machine key; one question with the
// organisation and the person from that signed entry and the session's
// confirm words; only Enter redeems (relay-core spec/PairQr.tla
// JoinConfirmed), and the issuer certifies the key by the entry.
package pairup

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/mdp/qrterminal/v3"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relaycore/core/pair"
)

// fresh ends every refusal after a QR was shown: the step that starts
// again (orgenrol.JoinByPair's refusals end with it too).
const fresh = "not joined. For a fresh QR: nfltr up"

// byCode is the way in without a phone (nfltr machines add's code).
const byCode = "nfltr machines add NAME on a machine of yours, then nfltr join <code> here"

// ErrNoTerminal: the question needs a terminal, so no QR is shown.
var ErrNoTerminal = errors.New("this computer is in no organisation, and pairing it asks one question at a terminal: not joined. For a QR, run nfltr up at a terminal; with no phone: " + byCode)

// ErrUnavailable: the relay serves no pair sessions.
var ErrUnavailable = errors.New("this computer is in no organisation, and its relay serves no pairing by QR yet: not joined. Join with a code: " + byCode + " (a new organisation: nfltr org init)")

// ConfirmWait is how long the question waits for Enter.
const ConfirmWait = 2 * time.Minute

// Session is a pair session the relay opened (the anon-share mailbox,
// kind=pair): its QR, the typed code for a phone that cannot scan it
// ("": none), its expiry, and its PAKE-confirmed record channel.
type Session struct {
	QR   pair.QR
	Code string
	Exp  time.Time
	Ch   pair.Channel
}

// Relay is the port to the relay: open a session for the machine key,
// and the organisation mailboxes of the relay the bundle names (as a
// member: the member log, the root and the issuer's enrolments).
type Relay interface {
	Open(ctx context.Context, machine crypto.PublicKey) (Session, error)
	Mailbox(b pair.Bundle) (orgenrol.Mailbox, error)
}

// Unavailable is the Relay of a relay that serves no pair sessions.
type Unavailable struct{}

func (Unavailable) Open(context.Context, crypto.PublicKey) (Session, error) {
	return Session{}, ErrUnavailable
}
func (Unavailable) Mailbox(pair.Bundle) (orgenrol.Mailbox, error) { return nil, ErrUnavailable }

// Flow is one nfltr up pairing. Dir is the machine enrolment's directory
// (orgmachine's layout), written only by a redeem; MachineID is this
// machine's relay id ("": none). Answer reads one line at the terminal
// (nil: none attached); Wait bounds it (0: ConfirmWait).
type Flow struct {
	Relay        Relay
	Key          ed25519.PrivateKey // the machine key
	Dir          string
	MachineID    string
	Hostname, OS string
	Out          io.Writer
	Answer       func(ctx context.Context) (string, error)
	Wait         time.Duration
	Now          func() time.Time
}

func (f Flow) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

func (f Flow) wait() time.Duration {
	if f.Wait == 0 {
		return ConfirmWait
	}
	return f.Wait
}

// Run shows the QR, waits for the phone, and joins only on Enter at the
// question; every refusal returns an error naming the next command.
func (f Flow) Run(ctx context.Context) error {
	if f.Answer == nil { // no QR the question could never follow
		return ErrNoTerminal
	}
	s, err := f.Relay.Open(ctx, f.Key.Public())
	if err != nil {
		return err
	}
	Screen(f.Out, s, f.now())
	c := pair.Computer{Key: f.Key, Hostname: f.Hostname, OS: f.OS, SID: s.QR.SID, Secret: s.QR.Secret[:], Exp: s.Exp, Now: f.Now}
	p, err := c.Run(ctx, s.Ch)
	if err != nil {
		if ctx.Err() != nil {
			return errors.New("stopped: " + fresh)
		}
		return err // core/pair's refusals end with fresh
	}
	b := p.Bundle
	mb, err := f.Relay.Mailbox(b)
	if err != nil {
		return fmt.Errorf("the organisation's relay %s: %w; %s", termtext.Safe(b.Relay), err, fresh)
	}
	pins := orgenrol.Pins{Root: fmt.Sprintf("sha256:%x", b.RootFP), Recovery: fmt.Sprintf("sha256:%x", b.RecoveryFP), MachineID: f.MachineID}
	var orgName string
	confirm := func(person, _ string) error {
		if person != b.Person {
			return fmt.Errorf("the signed entry pairs %s, the phone's bundle names %s", termtext.Safe(person), termtext.Safe(b.Person))
		}
		// the name the root signed (JoinByPair read the entry from this log)
		orgName = b.Org
		if l, err := orgenrol.ReadLog(ctx, mb, b.Org, p.Root, f.wait()); err == nil && l != nil && l.State().Name != "" {
			orgName = l.State().Name
		}
		Prompt(f.Out, orgName, person, p.Words)
		return f.confirm(ctx)
	}
	// the question's wait and the issuer's answer
	if _, err := orgenrol.JoinByPair(ctx, mb, f.Dir, pins, b.Org, f.Key, s.QR.SID, b.LogPos, confirm, f.wait()+orgenrol.AnswerWait, f.now); err != nil {
		return err // JoinByPair's refusals end with fresh
	}
	fmt.Fprintf(f.Out, "paired to %s in %s. Next: nfltr daemon install keeps this computer joined at every boot.\n", termtext.Safe(b.Person), termtext.Safe(orgName))
	return nil
}

// confirm is the question's answer: only Enter (an empty line) within
// the wait (JoinByPair ends its refusal with fresh).
func (f Flow) confirm(ctx context.Context) error {
	wait := f.wait()
	actx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	a, err := f.Answer(actx)
	switch {
	case ctx.Err() != nil:
		return errors.New("stopped")
	case actx.Err() != nil:
		return fmt.Errorf("no answer in %s", wait)
	case err != nil:
		return fmt.Errorf("the answer: %w", err)
	case strings.TrimRight(a, "\r\n") != "":
		return fmt.Errorf("answered %q, not Enter", strings.TrimSpace(a))
	}
	return nil
}

// Screen is the QR screen: the QR of the link, the link, the typed code
// with the machine key's four words, the no-phone way, and the wait.
func Screen(w io.Writer, s Session, now time.Time) {
	fmt.Fprintln(w, "This computer is in no organisation. Pair it to you: scan this QR with the nfltr app on your phone.")
	fmt.Fprintln(w)
	qrterminal.GenerateHalfBlock(s.QR.URL(), qrterminal.L, w)
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  %s\n", s.QR.URL())
	if s.Code != "" {
		fp := pair.FPWords(s.QR.FP)
		fmt.Fprintf(w, "  No camera? In the app, type %s and check it shows this computer as: %s\n", s.Code, strings.Join(fp[:], " "))
	}
	fmt.Fprintf(w, "  No phone with the app? %s\n", byCode)
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Waiting for your phone until %s (%d minutes). Ctrl-C stops.\n", s.Exp.Format("15:04"), int(s.Exp.Sub(now).Round(time.Minute).Minutes()))
}

// Prompt is the question, with the organisation and the person from the
// signed pair entry and this session's confirm words.
func Prompt(w io.Writer, orgName, person string, words [4]string) {
	fmt.Fprintf(w, "Join %s (%s) as %s?\n", termtext.Safe(orgName), strings.Join(words[:], " "), termtext.Safe(person)) // the words of whoever read the QR
	fmt.Fprint(w, "Press Enter only if your phone shows these same words. [Enter / Ctrl-C] ")
}
