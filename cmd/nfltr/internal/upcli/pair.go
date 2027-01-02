// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	"golang.org/x/term"

	"github.com/nfltr/nfltr/relay/client/machinecert"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/pairup"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/signedout"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/servicename"
)

// errNotJoined: no config file, no issuer and no organisation enrolment
// here: nfltr up pairs this computer (pairHere).
var errNotJoined = errors.New("this computer is in no organisation")

// pairRelay is the relay's pair sessions: none is served yet (the
// anon-share mailbox, kind=pair, is not built), so pairHere refuses with
// the code way before it shows a QR.
var pairRelay pairup.Relay = pairup.Unavailable{}

// pairTerminal reports whether the question can be asked: standard input
// and output are terminals.
var pairTerminal = func() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) // #nosec G115 -- file descriptors
}

// pairHere is nfltr up on a computer in no organisation (package pairup):
// the QR, the phone's pairing, then Enter joins. The machine key (Ed25519,
// the organisation's machine key type) lives in memory until the redeem
// installs it with the enrolment (orgenrol.JoinByPair), so a refusal
// leaves nothing behind.
func pairHere(out, errw io.Writer) int {
	if err := signedout.Refuse(filepath.Dir(transportcli.OrgIssuerDir())); err != nil {
		fmt.Fprintf(errw, "Error: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintf(errw, "Error: %v\n", err)
		return 1
	}
	host, _ := os.Hostname()
	org := transportcli.OrgIssuerDir()
	var relayID string // this machine's relay id, if it has one (nfltr join's pins)
	if c, err := machinecert.Load(filepath.Dir(org)); err == nil {
		relayID = c.MachineID
	}
	// the OFFER's hostname is the machine's name in the pair entry
	f := pairup.Flow{Relay: pairRelay, Key: key, Dir: filepath.Join(org, "machine"), MachineID: relayID, Hostname: servicename.Of(host), OS: runtime.GOOS, Out: out}
	if pairTerminal() {
		f.Answer = stdinLine
	}
	if err := f.Run(ctx); err != nil {
		fmt.Fprintf(errw, "\nError: %v\n", err)
		return 1
	}
	return 0
}

// stdinLine is one line typed at the terminal, or ctx's end.
func stdinLine(ctx context.Context) (string, error) {
	type line struct {
		s   string
		err error
	}
	c := make(chan line, 1)
	go func() {
		s, err := bufio.NewReader(os.Stdin).ReadString('\n')
		c <- line{s, err}
	}()
	select {
	case l := <-c:
		return l.s, l.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}
