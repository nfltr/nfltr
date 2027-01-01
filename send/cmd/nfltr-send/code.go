// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/send/share"
	"github.com/nfltr/nfltr/send/xfer"
)

// shareRelayEnv names a share relay (its https URL) a code is claimed at
// instead of the code's relay in the built-in list: a lab's.
const shareRelayEnv = "NFLTR_SEND_SHARE_RELAY"

// shareRelay is $NFLTR_SEND_SHARE_RELAY (a test's own).
var shareRelay = func() string { return os.Getenv(shareRelayEnv) }

// shareClient is the share client for the relay at base pinned to pin (a
// test's own reaches its sim relay).
var shareClient = func(base, pin string) *anonshare.Client {
	return &anonshare.Client{Base: base, Pin: pin}
}

// shareNF1Relay is the nf1 relay of the share relay at base: its own host (a
// test's sim relay has another).
var shareNF1Relay = func(base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	return u.Host
}

// isAddress reports whether s is an nf1 address rather than a share code.
// A link to a machine's inbox (https://ferry.nfltr.xyz/i#...) is one.
func isAddress(s string) bool {
	return strings.HasPrefix(strings.ToLower(s), "nf1") || strings.HasPrefix(s, capaddr.LinkBase)
}

// plainAddress is the nf1 address of s, a link to download from a machine's
// inbox (nfltr cp --link); any other s as it is. No error quotes s, a secret.
func plainAddress(s string) (string, error) {
	kind, a, err := capaddr.ParseLink(s)
	switch {
	case errors.Is(err, capaddr.ErrNotLink):
		return s, nil
	case err != nil:
		return "", err
	case kind != capaddr.LinkGet:
		return "", errors.New("that link is for sending files to a machine, and gives none: nfltr-send send takes it")
	}
	return capaddr.Format(a)
}

// linkClaim is this device's claim of a link for one device at t: nfltr
// receive's own on this device.
func linkClaim(t nfnet.Target) (string, error) {
	a, err := capaddr.Format(t.Address)
	if err != nil {
		return "", err
	}
	return xfer.DeviceClaim(filepath.Join(filepath.Dir(nfltrConfigPath()), "link-device"), a)
}

// codeShare is a claimed share: its transfer's nf1 address and the box's
// signalling session, ended with the transfer's verdict.
type codeShare struct {
	t  nfnet.Target
	s  *anonshare.Session
	mb *anonshare.HTTPMailbox
}

// end ends the share's box with the verdict reason.
func (c *codeShare) end(ctx context.Context, reason string) {
	_ = c.s.Close(ctx, reason)
	_ = c.mb.Close()
}

// claimCode claims the share code (or share link) at its relay and runs
// the exchange: the transfer's address arrives sealed under the share's
// key (send/share Claim). A wrong, spent or expired code fails with one
// line naming the next step.
func claimCode(ctx context.Context, code string) (*codeShare, error) {
	number, pw, err := anonshare.ParseCode(code)
	if err != nil {
		return nil, err
	}
	type hop struct {
		base, pin   string
		ch, id, dig int
	}
	var hops []hop
	if base := shareRelay(); base != "" {
		if id, ch, ok := relaylist.Split(number, relaylist.Builtin.CodeRelayDigits); ok {
			hops = append(hops, hop{base, "", ch, id, relaylist.Builtin.CodeRelayDigits})
		}
	} else {
		for _, h := range relaylist.Builtin.Resolve(number) {
			hops = append(hops, hop{h.Relay.URL, h.Relay.Pin, h.Channel, h.Relay.ID, h.Digits})
		}
	}
	if len(hops) == 0 {
		return nil, fmt.Errorf("the code %s names no share relay this nfltr-send knows: check it with the sender", number)
	}
	var mb *anonshare.HTTPMailbox
	var sid [16]byte
	var relay string
	for _, h := range hops {
		relay = shareNF1Relay(h.base)
		c := shareClient(h.base, h.pin)
		c.At = anonshare.At{Relay: h.id, Digits: h.dig}
		if mb, sid, err = c.ClaimChannel(ctx, h.ch); !errors.Is(err, anonshare.ErrUsedOrWrong) {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	s, t, err := share.Claim(ctx, mb, anonshare.Secret{Kind: anonshare.KindShare, SID: sid, Password: pw, Form: anonshare.FormWords}, relay)
	if err != nil {
		_ = mb.Close()
		return nil, err
	}
	return &codeShare{t: t, s: s, mb: mb}, nil
}

// receiveCode claims code and receives its transfer into dir on the one
// nf1 path (receiveWith), its sessions under the share's end bounds
// (send/share Watch, ShareDuplex); the box ends with the verdict.
func receiveCode(ctx context.Context, w io.Writer, cfg nfnet.Config, code string, mode nfnet.DirectMode, dir string, tries, conns int, asJSON bool) int {
	cs, err := claimCode(ctx, code)
	if err != nil {
		return failTo(w, asJSON, int(nfnet.CodeRefused), err)
	}
	cfg.Relay = cs.t.Address.Relay
	exit := receiveWith(ctx, w, cfg, cs.t, mode, dir, tries, conns, asJSON, 0, share.Watch)
	reason := anonshare.ReasonDone
	if exit != 0 {
		reason = anonshare.ReasonFailed
	}
	cs.end(ctx, reason)
	return exit
}
