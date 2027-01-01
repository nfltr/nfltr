// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package connect is the client-sessions frontend: the owner's sessions to
// its agents' ports and services that clients open over HTTP on the relay's
// proxy port (`nfltr tcp-connect`, `nfltr dial`, the connect sidecar,
// `nfltr ssh-proxy`): a data connection (data.go) at /connect/. Every session goes through the core's Reach (Core.Reach): the
// composition decides who a request's caller is (Frontend.Caller), the
// core who it may reach.
package connect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/core/relaystatus"
	"github.com/nfltr/nfltr/relaycore/core/session"
	"github.com/nfltr/nfltr/relaycore/platform/clientgen"
	"github.com/nfltr/nfltr/relaycore/platform/metrics"
	"google.golang.org/grpc/codes"
)

// Path is the route's prefix: /connect/, and
// the data connection's upgrade (dataplane.UpgradePath).
const Path = "/connect/"

// Config is the frontend's part of the relay's settings.
type Config struct {
	Enabled             bool // ssh.proxy.enabled or tcp.enabled
	MinClientGeneration int  // clientgen.Min
	E2EEPolicy          string
	// NF1 serves capability addresses (nf1.enabled): an upgrade with no
	// credential is a data connection that opens nf1 sessions only (nf1.go).
	NF1 bool
}

// Frontend serves /connect/ (ServeHTTP) on the composition's HTTP server.
type Frontend struct {
	Core   *session.Core
	Logger *slog.Logger
	Config func() Config
	// Caller is the principal r's sessions open as (Core.Open's caller):
	// zero when r carries no credential the composition accepts. An
	// identity.ErrBalanceExhausted error is answered 402 typed
	// (ERROR_REASON_BALANCE_EXHAUSTED); any other is as no credential.
	Caller func(r *http.Request) (identity.Principal, error)
	// Hold holds a session under caller's credential: a revocation or the
	// credential's expiry ends the returned context; nil, or ok false: the
	// session is not held.
	Hold func(ctx context.Context, caller identity.Principal) (held context.Context, release func(), ok bool)
	// Audit records a session's open (result "allowed" or "denied"); nil:
	// none.
	Audit func(r *http.Request, agentID string, open *pb.TCPData, result, why string)
	// Clients are the data connections served here, drained when the relay
	// leaves (drain.go).
	Clients Clients

	nf1Once sync.Once
	nf1     nf1Limits // nf1.go
}

// ServeHTTP serves a /connect/ request: a data connection.
//
// Security: only the agent's owner reaches it (Core.Reach; anyone else
// gets 404, as for an agent that does not exist); the agent ID is
// path-validated and a port is 1-65535, dialed on the operator's target
// host (ssh.proxy.target_host, default localhost) or a managed capability's
// address.
func (f *Frontend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == NF1WebSocketPath { // a browser's nf1 session (nf1ws.go)
		f.serveNF1WebSocket(w, r, f.Config())
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodConnect {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cfg := f.Config()
	if !cfg.Enabled {
		http.Error(w, "TCP proxy is not enabled on this server (set tcp.enabled=true)", http.StatusNotFound)
		return
	}
	// The client generation (clientgen), before anything is looked up:
	// every nfltr client of v2.0.0 or later sends it here. The data
	// connection of clients before it is gone; they fall back to HTTP/2
	// tunnels, which the generation setting takes or refuses.
	if dataplane.IsOldUpgrade(r) {
		metrics.RecordDataConnection(1, "connect")
		http.Error(w, agentwire.ClientGenerationTooOld, http.StatusUpgradeRequired)
		return
	}
	if !clientgen.Admit(cfg.MinClientGeneration, agentwire.ParseGeneration(r.Header.Values(agentwire.GenerationKey)), "http", r.UserAgent()) {
		http.Error(w, agentwire.ClientGenerationTooOld, http.StatusUpgradeRequired)
		return
	}
	caller, err := f.Caller(r)
	if errors.Is(err, identity.ErrBalanceExhausted) {
		relaystatus.WriteHTTP(w, http.StatusPaymentRequired, codes.FailedPrecondition, relayv1.ErrorReason_ERROR_REASON_BALANCE_EXHAUSTED, err.Error())
		return
	}
	if reason, ok := relaystatus.MachineReason(err); ok {
		relaystatus.WriteHTTP(w, http.StatusUnauthorized, codes.Unauthenticated, reason, err.Error()) // says why, and how to enrol
		return
	}
	if caller.Provider == "" && cfg.NF1 && dataplane.IsUpgrade(r) && r.URL.Path == dataplane.UpgradePath {
		release, ok := f.admitAnonymous(r)
		if !ok {
			relaystatus.WriteHTTP(w, http.StatusTooManyRequests, codes.ResourceExhausted, relayv1.ErrorReason_ERROR_REASON_LIMIT_EXCEEDED, "nf1: too many connections from this address")
			return
		}
		defer release()
		f.serveData(w, r, caller, cfg)
		return
	}
	if caller.Provider == "" {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	// tcp-connect's tunnels as sessions of one connection (data.go).
	if dataplane.IsUpgrade(r) && r.URL.Path == dataplane.UpgradePath {
		f.serveData(w, r, caller, cfg)
		return
	}

	// Every other session is a data connection; a request that is not one
	// has nothing to open.
	http.Error(w, "usage: upgrade "+dataplane.UpgradePath+" to a data connection (update nfltr)", http.StatusUpgradeRequired)
}

// Status is the HTTP status a /connect tunnel answers a refusal with.
func Status(reason relayv1.ErrorReason) int {
	switch reason {
	case relayv1.ErrorReason_ERROR_REASON_INVALID_ARGUMENT:
		return http.StatusBadRequest
	case relayv1.ErrorReason_ERROR_REASON_UNAUTHENTICATED:
		return http.StatusUnauthorized
	case relayv1.ErrorReason_ERROR_REASON_AGENT_NOT_FOUND, relayv1.ErrorReason_ERROR_REASON_UNKNOWN_SERVICE:
		return http.StatusNotFound
	case relayv1.ErrorReason_ERROR_REASON_E2EE_REQUIRED, relayv1.ErrorReason_ERROR_REASON_E2EE_UNAVAILABLE:
		return http.StatusUpgradeRequired
	case relayv1.ErrorReason_ERROR_REASON_BALANCE_EXHAUSTED:
		return http.StatusPaymentRequired
	}
	return http.StatusServiceUnavailable
}

// audit is Audit when set.
func (f *Frontend) audit(r *http.Request, agentID string, open *pb.TCPData, result, why string) {
	if f.Audit != nil {
		f.Audit(r, agentID, open, result, why)
	}
}

// AuditDetail is the detail of a session's audit record: its mode, e2ee
// (TLS the agent terminates, opaque to the relay) or plain.
func AuditDetail(open *pb.TCPData, why string) string {
	detail := fmt.Sprintf("target=%s e2ee=%t", open.GetTargetAddr(), open.GetE2Ee())
	if why != "" {
		detail += " " + why
	}
	return detail
}

// requestToken is the bearer token r presents (Authorization: Bearer);
// header names where it was.
func requestToken(r *http.Request) (token, header string) {
	auth := r.Header.Get("Authorization")
	if len(auth) > len("Bearer ") && strings.EqualFold(auth[:len("Bearer ")], "Bearer ") {
		return auth[len("Bearer "):], "Authorization"
	}
	return "", ""
}

// ErrNoCredential: the request presents no key and no client certificate.
var ErrNoCredential = errors.New("no credential")

// RequestPrincipal authenticates the token r presents (an Authorization bearer), else
// (none, or one no provider knows: a machine may send its own app's
// bearer) its TLS client certificate, with a; err is ErrNoCredential when
// it presents neither, else the provider chain's refusal
// (identity.Authenticate: e.g. identity.ErrBalanceExhausted, which a
// caller answers typed).
func RequestPrincipal(a *identity.Authenticator, r *http.Request, c identity.Credential) (p identity.Principal, header string, err error) {
	err = identity.ErrUnknownCredential
	if c.Token, header = requestToken(r); c.Token != "" {
		if p, err = a.Authenticate(r.Context(), c); !errors.Is(err, identity.ErrUnknownCredential) {
			return p, header, err
		}
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		if header == "" {
			return identity.Principal{}, "", ErrNoCredential
		}
		return p, header, err
	}
	c.Token, c.PeerCerts = "", r.TLS.PeerCertificates
	p, err = a.Authenticate(r.Context(), c)
	return p, "", err
}
