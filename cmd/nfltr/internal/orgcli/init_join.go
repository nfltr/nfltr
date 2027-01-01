// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/steps"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
)

// joinSelf joins this machine to the organisation init just made, under
// its account machine name in groups gs: by the code init's root signed
// into the member log, redeemed while the issuer's service runs
// here for the join (nfltr daemon or nfltr up serves it after).
// ready is init's first line: the organisation ready and whether this
// machine is in it; a machine with no relay certificate is told how to
// join later.
func joinSelf(gs []string, code ed25519.PrivateKey, e env) (ready string, err error) {
	in := strings.Join(gs, ",")
	later := fmt.Sprintf("nfltr org token --name <this machine's name> --group %s, then nfltr org join with it while nfltr up runs here", in)
	if e.self == nil {
		return fmt.Sprintf("Your organisation is ready (groups %s).", in), nil
	}
	name, err := e.self()
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Sprintf("Your organisation is ready (groups %s). This machine has no relay account, so it is not in it: after nfltr login, %s.", in, later), nil
	}
	if err != nil {
		return "", fmt.Errorf("the organisation is made; this machine's relay certificate: %w (join it: %s)", err, later)
	}
	var tok, root, rec string
	err = func() error {
		s, err := orgissuer.Lock(e.dir)
		if err != nil {
			return err
		}
		defer s.Unlock()
		iss, err := s.Open()
		if err != nil {
			return err
		}
		root, rec = orgid.Fingerprint(iss.Root()), orgid.Fingerprint(iss.Recovery())
		tok = formatCode(iss.OrgID(), code, name)
		return nil
	}()
	if err == nil {
		var mb orgenrol.Mailbox
		if mb, err = e.mailbox(); err == nil {
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			logger := slog.New(slog.NewTextHandler(e.stderr, &slog.HandlerOptions{Level: slog.LevelError}))
			go func() { defer close(done); _ = transportcli.OrgIssuer(e.dir, mb, logger, e.now).Run(ctx) }()
			je := e
			je.stdin, je.stdout = strings.NewReader(tok), io.Discard // init says it in its own words
			je.daemon = nil                                          // and installs the service itself, last (initDone)
			err = cmdJoin([]string{"--root", root, "--recovery", rec, "--token-file", "-"}, je)
			cancel()
			<-done
		}
	}
	if err != nil {
		err = fmt.Errorf("the organisation is made, but this machine (%s) did not join it: %w (join it: %s)", name, err, strings.Replace(later, "<this machine's name>", name, 1))
		return "", steps.Error(steps.Offline, err) // the join is the relay's to carry
	}
	return fmt.Sprintf("Your organisation is ready; this machine (%s) is in it, in group %s.", name, in), nil
}
