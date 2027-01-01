// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/steps"
)

// loginAppPage is loginSuccessPage for a sign-in that a program runs.
const loginAppPage = `<!doctype html>
<html><head><meta charset="utf-8"><title>nfltr · signed in</title>
<style>body{font-family:system-ui,sans-serif;max-width:34rem;margin:8rem auto;padding:0 1rem;line-height:1.5;color:#222}h1{font-size:1.4rem}</style></head>
<body>
<h1>✓ Signed in to nfltr</h1>
<p>You can close this tab and return to the app you came from.</p>
</body></html>`

// loginJSON is the browser sign-in for a program (package steps): it says the
// address it opened, then how it ended. The end of stdin cancels it, and a
// sign-in that did not end well leaves nothing. A machine signed in already is
// done. noBrowser: the program opens the address.
func loginJSON(machine string, noBrowser bool, timeout time.Duration, stdin io.Reader, stdout, stderr io.Writer) int {
	t := steps.New(stdin, stdout)
	name, err := signInJSON(t, machine, noBrowser, timeout, stdin)
	if err == nil {
		err = resume(stderr, stderr) // before it says that it is done: somebody else's sign-in is not
	}
	t.End(steps.Line{Text: name}, err)
	if err != nil {
		_, _ = io.WriteString(stderr, "Error: login failed: "+err.Error()+"\n")
		return 1
	}
	return linked(0)
}

func signInJSON(t *steps.Talk, machine string, noBrowser bool, timeout time.Duration, stdin io.Reader) (string, error) {
	if machinecli.RefuseOverGood(false) != nil {
		if !relayRefusesUs() {
			return "", nil
		}
		_ = machinecli.RefuseOverGood(true) // as --replace: the relay ended the one here
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	go func() {
		_, _ = io.Copy(io.Discard, stdin)
		cancel(steps.Error(steps.Cancelled, errors.New("cancelled")))
	}()
	login, err := machinecli.NewLogin()
	if err != nil {
		return "", err
	}
	res, err := browserSignIn(ctx, loginSignupURL, machine, login.CSR, timeout, loginAppPage, func(u, fingerprint string) {
		if !noBrowser {
			_ = loginOpenBrowser(u) // not opened: the program has the address
		}
		_ = t.Say(steps.Line{Step: "browser", URL: u, Fingerprint: fingerprint})
	})
	switch {
	case errors.Is(err, errLoginTimeout):
		return "", steps.Error(steps.Timeout, err)
	case ctx.Err() != nil:
		return "", context.Cause(ctx)
	case err != nil:
		return "", steps.Error(steps.Refused, err)
	}
	cert, err := login.Save(res.chain, res.machineID, res.name, res.group)
	if err != nil {
		return "", err
	}
	return cert.Name, nil
}

// relayRefusesUs is whether the relay takes this machine's good certificate
// no more: it was revoked, so signing in again makes a new one.
func relayRefusesUs() bool {
	_, err := loginAccountOrg()
	return relayRefuses(err)
}
