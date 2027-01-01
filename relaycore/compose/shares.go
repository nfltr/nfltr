// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/frontend"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/relaycore/core/session"
	"github.com/nfltr/nfltr/relaycore/frontend/connect"
	"github.com/nfltr/nfltr/relaycore/services"
	"github.com/spf13/viper"
)

// accountsService is the tcp service an accounts service agent declares.
const accountsService = "accounts"

// shareGrants verifies share codes the accounts service issued
// (accounts.service: <owner>/<agent>[,...]), asking the service for each
// code it has not cached (frontend.ServiceGrantLookup over a session to
// the agent's accounts service) and reporting each code it granted, so the
// service keeps it reserved for its agent (frontend.ShareUses,
// http.share_reservation_ttl); nil without accounts.service: no shares.
// The core issues, lists and revokes none. journal is the service's word
// that it revoked something (sharecode.JournalPath, with the key of the
// service's owner): the core then reads every code again.
func shareGrants(c *session.Core, auth *identity.Authenticator, logger *slog.Logger, spec string) (_ frontend.GrantVerifier, journal http.Handler, _ error) {
	if spec == "" {
		return nil, nil, nil
	}
	type agent struct{ owner, id string }
	var agents []agent
	for e := range strings.SplitSeq(spec, ",") {
		owner, id, ok := strings.Cut(strings.TrimSpace(e), "/")
		if !ok || owner == "" || id == "" || strings.ContainsAny(id, "/\\") {
			return nil, nil, fmt.Errorf("accounts.service %q: want <owner>/<agent>", e)
		}
		agents = append(agents, agent{owner, id})
	}
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var last error = session.ErrOffline
		for _, a := range agents {
			// Never another account's agent of that name.
			if got, err := c.Dispatcher.OwnerForAgent(a.id); err != nil || !strings.EqualFold(got, a.owner) {
				if err != nil {
					last = err
				}
				continue
			}
			conn, err := c.ServiceConn(ctx, a.id, accountsService)
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}
	// The service answers only requests the relay signed with its identity
	// key (services.RelayOnly), and its agents are the relay's alone.
	id, err := serviceIdentity(viper.GetString("anon.share.identity_key"))
	if err != nil {
		return nil, nil, err
	}
	c.Dispatcher.Config.Uncounted = func(agentID string) bool {
		return slices.ContainsFunc(agents, func(a agent) bool { return a.id == agentID })
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: services.SignRelayRequests(func() ed25519.PrivateKey { return id }, accountsService, nil,
		&http.Transport{DialContext: dial, MaxIdleConnsPerHost: -1, DisableCompression: true})}
	base := "http://" + accountsService + ".service"
	uses := &frontend.ShareUses{
		Send:    frontend.ServiceShareUses(client, base),
		Reserve: func() time.Duration { return viper.GetDuration("http.share_reservation_ttl") },
		After:   shareUsesFlush, Log: logger.Warn,
	}
	grants := frontend.NewCachedGrants(frontend.ServiceGrantLookup(client, base), nil)
	grants.UsedEnd = uses.UsedEnding
	journal = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _, err := connect.RequestPrincipal(auth, r, identity.Credential{})
		if err != nil || r.Method != http.MethodPost || !slices.ContainsFunc(agents, func(a agent) bool { return strings.EqualFold(p.Owner, a.owner) }) {
			http.NotFound(w, r)
			return
		}
		grants.ForgetAll()
		w.WriteHeader(http.StatusNoContent)
	})
	return grants, journal, nil
}

// serviceIdentity reads the identity key file f the relay signs its
// requests to the accounts service with; none refuses the start, naming
// what to set.
func serviceIdentity(f string) (ed25519.PrivateKey, error) {
	if f == "" {
		return nil, errors.New("accounts.service needs anon.share.identity_key (ANON_SHARE_IDENTITY_KEY): the relay signs every request to the service with it; make the key file once (base64 of a 32-byte Ed25519 seed, mode 600; nfltr-relay identity --key FILE makes one), set anon.share.identity_key to it, and give the service its pin as NFLTR_RELAY_PIN")
	}
	id, err := relaylist.LoadIdentity(f)
	if err != nil {
		return nil, fmt.Errorf("anon.share.identity_key: %w", err)
	}
	return id, nil
}

// shareUsesFlush is how long granted codes accumulate before the core
// reports them (the relay's credential and share facts flush alike).
const shareUsesFlush = 30 * time.Second
