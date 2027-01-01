// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package dataplane

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
)

// A client (tcp-connect) turns a TLS connection to the relay's HTTP port
// into a data connection with an HTTP/1.1 upgrade: the request's bearer
// token, else the TLS client certificate, is its credential, and a link
// hello (version 2, no credential: the request carried it) follows the
// 101. Clients before nfltr v2.0.0
// asked for "nfdp/1" (link version 1 without a hello), which a relay of
// this package answers with 426 (OldUpgradeToken).
const (
	UpgradePath     = "/connect/"
	UpgradeToken    = "nfdp/2"
	OldUpgradeToken = "nfdp/1"
)

// The data connection over QUIC: a client connects to the relay's UDP port
// offering ConnectALPN alone (no hello: the request carries its
// credential), opens one quiclink session with header ConnectProto and
// sends on it the upgrade request it sends on TCP; the link follows the
// 101 as there. A relay that does not take it refuses the connection or
// resets the session, and the client stays on TCP.
const (
	ConnectALPN  = "nfltr-connect/1"
	ConnectProto = UpgradeToken
)

// NoUpgradeError is a server's answer to the upgrade other than 101: it
// does not take data connections there (it predates them, a proxy in
// between refuses upgrades) or refused the request.
type NoUpgradeError struct {
	Status int
	Body   string // the answer's first MaxRefusalBody bytes: a refusal's google.rpc.Status JSON (relay-core relaystatus.WriteHTTP) names its reason
}

// MaxRefusalBody bounds the NoUpgradeError.Body kept.
const MaxRefusalBody = 1024

func (e *NoUpgradeError) Error() string {
	return fmt.Sprintf("dataplane: relay answered the upgrade with %d", e.Status)
}

// IsUpgrade reports whether r asks to upgrade to a data connection.
func IsUpgrade(r *http.Request) bool {
	return r.ProtoMajor == 1 && r.Method == http.MethodGet && strings.EqualFold(r.Header.Get("Upgrade"), UpgradeToken)
}

// IsOldUpgrade reports whether r asks for the data connection of clients
// before nfltr v2.0.0, which this package no longer speaks.
func IsOldUpgrade(r *http.Request) bool {
	return r.ProtoMajor == 1 && r.Method == http.MethodGet && strings.EqualFold(r.Header.Get("Upgrade"), OldUpgradeToken)
}

// parseWindow parses a window announced in a header.
func parseWindow(s string) (int, error) {
	w, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("dataplane: window %q: %w", s, err)
	}
	return link.CheckWindow(uint32(w))
}

// E2EEPolicyHeader is the header of a relay's 101 to a data connection
// upgrade that states its operator's end-to-end encryption policy for TCP
// sessions: "require", "allow" or "forbid".
const E2EEPolicyHeader = "X-Nfltr-E2EE-Policy"

// ExtraHeader is the header ("1") of an upgrade with no credential that
// says its connection is one more of a transfer that has or opens another:
// the relay counts it against its source address's own budget of extra
// connections, which leaves the one for the other clients behind that
// address whole, and refuses it (429) sooner than it would a first one. It
// only lowers what the relay grants, so nothing proves it.
const ExtraHeader = "X-Nfltr-Nf1-Extra"

// UpgradeExtra is Upgrade with no credential for one more connection of a
// transfer (ExtraHeader).
func UpgradeExtra(ctx context.Context, nc net.Conn, host string, window int) (*Mux, http.Header, error) {
	return upgrade(ctx, nc, host, "", ExtraHeader+": 1\r\n", window)
}

// Upgrade asks the relay at host (nc: TLS done, or plain TCP to a
// plaintext relay) to make nc a data connection, with token (a bearer; "": the TLS client certificate) as the
// credential and window as this side's window, and binds the link; ctx
// bounds the whole exchange. It returns the relay's 101 header too
// (AnswerHeader, E2EEPolicyHeader).
func Upgrade(ctx context.Context, nc net.Conn, host, token string, window int) (*Mux, http.Header, error) {
	return upgrade(ctx, nc, host, token, "", window)
}

// upgrade is Upgrade with extra header lines in the request.
func upgrade(ctx context.Context, nc net.Conn, host, token, extra string, window int) (*Mux, http.Header, error) {
	hdr, err := requestUpgrade(nc, host, token, extra)
	if err != nil {
		return nil, nil, err
	}
	c, err := link.Client(ctx, nc, ClientConfig(window))
	if err != nil {
		return nil, nil, err
	}
	return NewMux(c), hdr, nil
}

// RequestUpgrade is Upgrade's HTTP exchange alone: the request and the
// relay's 101, whose header it returns. nc is then ready for link.Client
// with ClientConfig: a link.Pool's Dial (one data connection more when one
// carries its most sessions) does this, the Pool the link. nc's deadline
// bounds it.
func RequestUpgrade(nc net.Conn, host, token string) (http.Header, error) {
	return requestUpgrade(nc, host, token, "")
}

// requestUpgrade is RequestUpgrade with extra header lines.
func requestUpgrade(nc net.Conn, host, token, extra string) (http.Header, error) {
	req := "GET " + UpgradePath + " HTTP/1.1\r\nHost: " + host +
		"\r\nConnection: Upgrade\r\nUpgrade: " + UpgradeToken +
		"\r\n" + agentwire.GenerationKey + ": " + strconv.Itoa(agentwire.Generation) + "\r\n" + extra
	if token != "" {
		req += "Authorization: Bearer " + token + "\r\n"
	}
	req += "\r\n"
	if _, err := nc.Write([]byte(req)); err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(nc, 512)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(resp.Header.Get("Upgrade"), UpgradeToken) {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxRefusalBody)) // nc's deadline bounds it
		_ = resp.Body.Close()
		return nil, &NoUpgradeError{Status: resp.StatusCode, Body: string(body)}
	}
	_ = resp.Body.Close()
	if br.Buffered() > 0 { // the server waits for the hello
		return nil, link.ErrFrame
	}
	return resp.Header, nil
}

// ClientConfig is the link Config of a client's data connection after the
// upgrade, window its side's window: no credential in the hello (the
// request carried it).
func ClientConfig(window int) link.Config {
	return link.Config{Window: window, Auth: link.NoAuth}
}

// Accept answers an upgrade request on its hijacked connection nc with 101
// and binds the link (the request carried the credential), announcing
// window; ctx bounds the hello. The 101 says the relay answers sessions
// that ask (AnswerHeader: read by clients that answer in band, nfltr
// v2.1.6; a client with link's FeatureChain reads the answers link's own
// way) and states e2eePolicy (E2EEPolicyHeader).
func Accept(ctx context.Context, nc net.Conn, window int, e2eePolicy string) (*Mux, error) {
	resp := "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + UpgradeToken +
		"\r\n" + AnswerHeader + ": 1\r\n" + E2EEPolicyHeader + ": " + e2eePolicy + "\r\n\r\n"
	if _, err := nc.Write([]byte(resp)); err != nil {
		return nil, err
	}
	// Hop: the relay joins its sessions onward, so an end is acknowledged
	// once the far end took it (link FeatureEndAck), not on the relay's read.
	c, _, err := link.Server(ctx, nc, link.Config{Window: window, Auth: link.NoAuth, Hop: true})
	if err != nil {
		return nil, err
	}
	return NewMux(c), nil
}
