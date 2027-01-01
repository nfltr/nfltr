// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pairup

// nfltr up on a computer in no organisation (relay-core
// spec/PairQr.tla, the computer's side): the refusals before any QR and
// the screens. The join itself (a fake phone, the member log, the issuer
// over the in-process relay) is orgcli's TestUpPairJoins.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relaycore/core/pair"
)

var update = flag.Bool("update", false, "rewrite the golden screens")

// opens counts the sessions asked for; it serves none.
type opens struct{ n int }

func (o *opens) Open(context.Context, crypto.PublicKey) (Session, error) {
	o.n++
	return Session{}, ErrUnavailable
}
func (o *opens) Mailbox(pair.Bundle) (orgenrol.Mailbox, error) { return nil, ErrUnavailable }

func key(t *testing.T) ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestPairNoTerminal(t *testing.T) {
	var r opens
	var out bytes.Buffer
	err := Flow{Relay: &r, Key: key(t), Out: &out}.Run(t.Context())
	if !errors.Is(err, ErrNoTerminal) || !strings.Contains(err.Error(), "nfltr machines add NAME") || !strings.Contains(err.Error(), "run nfltr up at a terminal") {
		t.Fatalf("no terminal: %v", err)
	}
	if out.Len() != 0 || r.n != 0 {
		t.Errorf("no terminal opened a session or showed a QR: %q", out.String())
	}
}

func TestPairUnavailable(t *testing.T) {
	var out bytes.Buffer
	f := Flow{Relay: Unavailable{}, Key: key(t), Out: &out, Answer: func(context.Context) (string, error) { return "\n", nil }}
	err := f.Run(t.Context())
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "nfltr join <code>") || !strings.Contains(err.Error(), "nfltr org init") {
		t.Fatalf("unavailable: %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("a QR before the refusal: %q", out.String())
	}
}

// The screens, golden: the QR screen and the prompt.
func TestPairScreensGolden(t *testing.T) {
	var q pair.QR
	q.Host = "relay.example"
	for i := range q.SID {
		q.SID[i], q.Secret[i] = byte(i), byte(0xf0+i)
	}
	for i := range q.FP {
		q.FP[i] = byte(i * 7)
	}
	at := time.Date(2026, 12, 8, 22, 0, 0, 0, time.UTC)
	var b bytes.Buffer
	Screen(&b, Session{QR: q, Code: "7-apple-river-stone", Exp: at.Add(pair.Life)}, at)
	b.WriteString("----\n")
	Prompt(&b, "Acme", "alice@example.com", [4]string{"abandon", "ability", "able", "about"})
	golden(t, "screens.golden", b.Bytes())
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p) // #nosec G304 -- testdata
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs (go test -update rewrites it):\n%s", name, got)
	}
}

// Whoever reads the QR first names the organisation and the person of the
// question: their words take nothing from it, and add no line.
func TestPairPromptKeepsItsTwoLines(t *testing.T) {
	t.Parallel()
	const hostile = "Acme\n\x1b[8m\r\u202e\u009b2J"
	var b bytes.Buffer
	Prompt(&b, hostile, hostile, [4]string{"abandon", "ability", "able", "about"})
	if s := b.String(); strings.Count(s, "\n") != 1 || strings.ContainsAny(s, "\r\x1b\u202e\u009b") {
		t.Errorf("the question is %q", s)
	}
}
