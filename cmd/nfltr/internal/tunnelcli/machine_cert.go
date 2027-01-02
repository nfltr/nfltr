// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"net/http"
	"os"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/relay/client/relayoutage"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// machineCredential is the machine certificate cfg's agent presents to
// the relay (nfltr login); nil: none (machinecli.For).
func machineCredential(cfg *Config) *machinecli.Credential {
	return machinecli.For(cfg.Server, cfg.TLS, cfg.TLSCert != "" || cliutil.TokenFile() != "")
}

// MachineName is the relay machine name of the certificate this machine
// holds for cfg's relay ("" none): the <where> of its services' dial
// names, <machine>/<service>.
func MachineName(cfg *Config) string {
	if mc := machineCredential(cfg); mc != nil {
		return mc.Name()
	}
	return ""
}

// certShareClient is relayoutage.ShareClient presenting mc: the share
// request authenticates as the machine, as its agent connection does.
func certShareClient(mc *machinecli.Credential) *http.Client {
	return relaytrust.Client(&http.Client{
		Timeout: 20 * time.Second,
		Transport: relayoutage.Throttled(&http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			TLSClientConfig:       mc.TLSConfig(relaytrust.WithPin(nil, os.Getenv(relaytrust.PinEnv))),
			ForceAttemptHTTP2:     true,
			DisableKeepAlives:     true, // one share per agent connection: keep no relay memory (ShareClient)
			ResponseHeaderTimeout: 8 * time.Second,
		}),
	})
}
