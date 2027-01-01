// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecli

import "github.com/nfltr/nfltr/relay/client/machinecred"

// Credential is this machine's certificate for its relay
// (github.com/nfltr/nfltr/relay/client/machinecred).
type Credential = machinecred.Credential

// ErrRefused ends a command whose machine certificate the relay refused.
var ErrRefused = machinecred.ErrRefused

// Forget drops the credentials loaded so far.
func Forget() { machinecred.Forget() }

// ForRelay is this machine's credential for the relay at server; nil when
// the machine holds no certificate for it (machinecred.ForRelay).
func ForRelay(server string) *Credential { return signIn(machinecred.ForRelay(dir(), server)) }

// OnDisk is ForRelay by the files as they are now (machinecred.OnDisk).
func OnDisk(server string) *Credential { return signIn(machinecred.OnDisk(dir(), server)) }

// signIn names RevokedFix as c's sign-in command: a refusal's one line
// ends with the command for the relay in use, or for an organisation's
// machine its way back under a new name.
func signIn(c *Credential) *Credential {
	if c != nil {
		c.SetSignIn(RevokedFix())
	}
	return c
}

// For is the credential an agent dialing server presents (machinecred.For).
// A config copied from another machine is said once (CopyIsNoticed).
func For(server string, useTLS, ownCert bool) *Credential {
	NoticeCopy()
	return signIn(machinecred.For(dir(), server, useTLS, ownCert))
}
