// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"errors"
	"flag"
	"slices"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

func RegisterSharedShareFlags(fs *flag.FlagSet, cfg *Config, noShare *bool, shareHeaders *StringSlice) {
	fs.BoolVar(&cfg.Share, "share", cliutil.EnvOrBool("SHARE", true), "request a public share URL after connecting (default: true)")
	if noShare != nil {
		fs.BoolVar(noShare, "no-share", cliutil.EnvOrBool("NO_SHARE", false), "disable automatic share URL")
	}
	fs.StringVar(&cfg.HTTPAddr, "http-addr", cliutil.EnvOrDefault("HTTP_SERVER_ADDR", ""), "HTTP `address` of the relay for share and control-plane APIs")
	cliutil.SecretEnvStringVar(fs, &cfg.ShareAuth, "share-auth", "NFLTR_SHARE_AUTH", "HTTP Basic Auth `user:password` for share URL visitors")
	fs.StringVar(&cfg.ShareIPAllowlist, "share-ip-allowlist", cliutil.EnvOrDefault("NFLTR_SHARE_IP_ALLOWLIST", ""), "comma-separated `IP/CIDR` allowlist for share URL visitors")
	fs.StringVar(&cfg.ShareBearer, "share-bearer", cliutil.EnvOrDefault("NFLTR_SHARE_BEARER", ""), "require Bearer `token` for share URL visitors")
	if shareHeaders != nil {
		fs.Var(shareHeaders, "share-header",
			"require HTTP `Header=Value` for share URL visitors (repeatable)")
	}
	fs.StringVar(&cfg.SharePreset, "share-preset", cliutil.EnvOrDefault("NFLTR_SHARE_PRESET", ""), "share workflow preset: `public`, `review`, or `webhook`")
	fs.BoolVar(&cfg.ShareLogin, "share-login", cliutil.EnvOrBool("NFLTR_SHARE_LOGIN", false), "share URL visitors must sign in to the relay's accounts as this machine's owner (or a --share-login-allow email); not with an agent certificate (--e2ee-cert, --acme-domain) or --mode passthrough")
	fs.StringVar(&cfg.ShareLoginAllow, "share-login-allow", cliutil.EnvOrDefault("NFLTR_SHARE_LOGIN_ALLOW", ""), "comma-separated `emails` a --share-login share also admits")
	fs.StringVar(&cfg.ShareTTL, "share-ttl", cliutil.EnvOrDefault("NFLTR_SHARE_TTL", ""), "how long the share URL lives without a visit, `duration` (for example 30m or 2h; default and cap: the relay's, 24h on nfltr.xyz); each visit starts it again")
}

// CheckShareLogin refuses a sign-in share the relay could not check: one
// whose TLS ends on the agent (its own certificate) or on the local service
// (passthrough), where the relay sees no request, so no visitor's sign-in;
// or emails but no sign-in. A
// share without an agent certificate is the relay's to end, whatever --e2ee
// says, so it takes a sign-in.
func CheckShareLogin(cfg *Config) error {
	switch {
	case cfg.ShareLoginAllow != "" && !cfg.ShareLogin:
		return errors.New("--share-login-allow needs --share-login")
	case cfg.ShareLogin && shareTLSOnAgent(cfg):
		return errors.New("--share-login needs a share the relay ends TLS for: the relay checks who visits, and TLS that ends on this agent (--e2ee-cert, --acme-domain) or on the local service (--mode passthrough) hides the visit from it")
	}
	return nil
}

// shareTLSOnAgent reports whether a share's TLS ends on this agent (its
// own certificate) or on the local service (passthrough): the relay then
// passes it through, else it ends it itself (ShareRequest's "e2ee").
func shareTLSOnAgent(cfg *Config) bool {
	return cfg.E2EECert != "" || cfg.ACMEDomain != "" || cfg.TLSPassthrough
}

func RegisterSharedBrowserModeFlags(fs *flag.FlagSet, cfg *Config, mode *string) {
	if mode != nil {
		fs.StringVar(mode, "mode", cliutil.EnvOrDefault("NFLTR_MODE", ""), "tunnel mode: `verified` or `inspectable` (preferred over --e2ee)")
	}
	fs.BoolVar(&cfg.E2EE, "e2ee", cliutil.EnvOrBool("NFLTR_E2EE", true), "end TLS on this machine, not on the relay, where this machine has a certificate: --e2ee-cert/--e2ee-key or --acme-domain for a share link's host name, or a generated self-signed one for clients that pin it when there is no share link (--share=false); a share link without such a certificate has its TLS ended by the relay, which can read its traffic")
	fs.StringVar(&cfg.E2EECert, "e2ee-cert", cliutil.EnvOrDefault("NFLTR_E2EE_CERT", ""), "TLS certificate `file` for E2EE termination (implies --e2ee)")
	fs.StringVar(&cfg.E2EEKey, "e2ee-key", cliutil.EnvOrDefault("NFLTR_E2EE_KEY", ""), "TLS key `file` for E2EE termination (implies --e2ee)")
	fs.StringVar(&cfg.ACMEDomain, "acme-domain", cliutil.EnvOrDefault("NFLTR_ACME_DOMAIN", ""), "obtain Let's Encrypt certificate for `domain` (implies --e2ee; requires port 443 reachable)")
}

// advertisedCapabilities are caps as the relay is told them: browse, which
// the dashboard draws as a link to /browse/<agent>/, only when a default
// route answers there. A services agent's routes are its services'
// prefixes (`nfltr up` agent:), so its root is a 404.
func advertisedCapabilities(caps []string, routes routeMap) []string {
	if _, ok := routes[""]; ok {
		return caps
	}
	return slices.DeleteFunc(slices.Clone(caps), func(c string) bool { return c == "browse" })
}
