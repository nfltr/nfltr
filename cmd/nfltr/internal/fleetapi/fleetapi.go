// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package fleetapi is the accounts service's Fleet API as this machine
// calls it (nfltr-relay's services/accounts dashboard_fleet.go): the
// relay's HTTP base, the machine certificate, and a refusal as what
// happened and the command that fixes it. nfltr machines, nfltr groups
// (fleetcli) and the organisation's relay calls (orgcli) share it.
package fleetapi

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/relay/client/relayoutage"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relay/org/relayname"
	"github.com/nfltr/nfltr/relaycore/core/identity"
)

// Client is the account a command acts on: the relay's HTTP base URL and
// the machine's certificate (cliconfig.ResolveRelay).
type Client struct {
	base     string
	pin      string // the relay's pinned certificate (relaytrust.PinEnv), "" for none
	http     *http.Client
	OwnRelay bool // a relay saved with nfltr login --relay
}

// New is the client of the relay getenv names (cliconfig.ResolveRelay).
func New(getenv func(string) string) (Client, error) { return newClient(getenv, machinecli.ForRelay) }

// NewOnDisk is New as the machine the files name now: a login beside a
// running service enrols the machine again, and that enrolment's link is
// asked for as that enrolment.
func NewOnDisk(getenv func(string) string) (Client, error) {
	return newClient(getenv, machinecli.OnDisk)
}

func newClient(getenv func(string) string, credential func(string) *machinecli.Credential) (Client, error) {
	r, _ := cliconfig.ResolveRelay(getenv)
	base := machinecli.RelayBase(r, getenv)
	mc := credential(cmp.Or(r.Server, cliconfig.DefaultServer))
	if mc == nil {
		return Client{}, fmt.Errorf("no machine certificate: nfltr login (an admin's or the owner's machine)")
	}
	machinecli.NoticeCopy() // spec/identity CopyIsNoticed
	own := strings.TrimSpace(cliconfig.LoadConfig().Server)
	pin, _ := relaytrust.ParsePin(getenv(relaytrust.PinEnv))
	return Client{base: base, pin: pin, http: relaytrust.Client(&http.Client{Timeout: 30 * time.Second, Transport: relayoutage.Throttled(machinecli.Transport(mc, nil))}),
		OwnRelay: own != "" && own != cliconfig.DefaultServer}, nil
}

// RelayName is the relay this client calls as a signature for it names it
// (relay org relayname): the public name it dials, which TLS proves on every
// call, or else the certificate the relay proves now. Nothing the relay
// says is in it.
func (c Client) RelayName() (string, error) {
	u, err := url.Parse(c.base)
	if err != nil {
		return "", err
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("%s is not called over TLS, so nothing proves which relay it is and nothing was signed for it: nfltr login --relay <host:port>", c.base)
	}
	name, public := relayname.Public(u.Host)
	if public && c.pin == "" {
		return name, nil
	}
	req, err := http.NewRequest(http.MethodHead, c.base+"/", nil)
	if err != nil {
		return "", err
	}
	resp, err := c.http.Transport.RoundTrip(req) // no redirect: this host's certificate
	if err != nil {
		return "", cliutil.RelayUnreachable(err, u.Host)
	}
	_ = resp.Body.Close()
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return "", fmt.Errorf("%s showed no certificate", u.Host)
	}
	leaf := resp.TLS.PeerCertificates[0].Raw
	if public && relaytrust.Fingerprint(leaf) != c.pin { // verified by its name: the pin is an earlier certificate's
		return name, nil
	}
	return relayname.OfCertificate(leaf), nil
}

// Do calls path; body and out are JSON (nil for none).
func (c Client) Do(method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return cliutil.RelayUnreachable(err, req.URL.Host)
	}
	defer resp.Body.Close() //nolint:errcheck
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 != 2 {
		return StatusError{resp.StatusCode, Refusal(resp.StatusCode, strings.TrimSpace(string(data)), c.OwnRelay)}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

// StatusError is a refused call's HTTP status beside what Refusal says.
type StatusError struct {
	Status int
	error
}

func (e StatusError) Unwrap() error { return e.error }

// NewStatusError is a refusal of HTTP status with err (a caller's fake
// relay in its tests).
func NewStatusError(status int, err error) StatusError { return StatusError{status, err} }

// ErrOwnRelay is Refusal's on a relay of one's own: its machines are its
// key file's.
var ErrOwnRelay = errors.New("your own relay has no machines API: on the relay, nfltr relay machines list|code|revoke --data-dir <its data dir>; the organisation's machines: nfltr org status on its issuer's machine")

// Refusal is a refused machines call as what happened and the command
// that fixes it (spec/identity RefusalNamesTheFix).
func Refusal(status int, body string, ownRelay bool) error {
	body = termtext.Long(body)
	switch {
	case status == http.StatusUnauthorized:
		return fmt.Errorf("the relay no longer accepts this machine (revoked, replaced, or off for more than 90 days: nfltr status shows which): %s (relay: %s)", machinecli.RevokedFix(), body)
	case status == http.StatusForbidden && strings.Contains(body, "names no admin power"): // perhaps the owner's own machine: the relay names the commands
		return fmt.Errorf("this machine may not do admin tasks (relay: %s)", body)
	case status == http.StatusForbidden:
		return fmt.Errorf("this machine may not do admin tasks (its person is not the organisation's owner or an admin): run it on an admin's or the owner's machine (relay: %s)", body)
	case status == http.StatusNotFound && ownRelay:
		return ErrOwnRelay
	}
	return fmt.Errorf("HTTP %d: %s", status, body)
}

// MachineName is a machine's name in a relay's list as it is shown, and as
// it stands in a command to run: one no machine can have is quoted, as the
// relay's words.
func MachineName(name string) string {
	if name == "" || identity.ValidMachineName(name) {
		return name
	}
	return termtext.Quote(name)
}
