// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliconfig

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/nfltr/nfltr/internal/platform/proxyurl"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// DefaultServer is the hosted relay's gRPC address, the default of every
// --server flag (cliutil.ServerFlag).
const DefaultServer = proxyurl.HostedRelayServer

// Relay is the relay account a command targets when its flags name none.
type Relay struct {
	Server, ProxyURL string
	// Source names where the relay came from, for the operator.
	Source string
}

// ResolveRelay resolves the relay the way nfltr commands do when no flag
// names one: NFLTR_SERVER / NFLTR_PROXY_URL, else the saved config's server,
// else the relay this machine holds a certificate for. The saved HTTP URL
// comes with the saved server only. ok is false when nothing names a relay:
// the zero-setup local mode.
func ResolveRelay(getenv func(string) string) (Relay, bool) {
	saved := LoadConfig()
	env := func(k string) string { return strings.TrimSpace(getenv(k)) }
	r := Relay{Server: env("NFLTR_SERVER"), ProxyURL: env("NFLTR_PROXY_URL")}
	switch {
	case r.Server != "" && r.Server == strings.TrimSpace(saved.Server): // exported by SavedRelayEnv
		r.Source = "saved config " + ConfigPath()
	case r.Server != "":
		r.Source = "NFLTR_SERVER"
	case r.ProxyURL != "":
		r.Source = "NFLTR_PROXY_URL"
	case strings.TrimSpace(saved.Server) != "":
		r.Server, r.Source = strings.TrimSpace(saved.Server), "saved config "+ConfigPath()
		r.ProxyURL = strings.TrimSpace(saved.ProxyURL)
	case savedMachineRelay(&r):
	default:
		return Relay{}, false
	}
	return r, true
}

// SavedRelayCertPin is the saved pinned relay certificate fingerprint
// (`nfltr login --relay --cert-sha256`).
func SavedRelayCertPin() string { return strings.TrimSpace(loadQuiet().RelayCertSHA256) }

// SavedRelayEnv is the saved relay (`nfltr login --relay`) as the
// NFLTR_SERVER / NFLTR_PROXY_URL to export before any command parses its
// flags, or nil when the environment already names a relay (NFLTR_SERVER,
// NFLTR_PROXY_URL) or none is saved. Every --server
// default, derived HTTP URL and child process then uses the relay the saved
// machine belongs to; without it, commands that do not call ResolveRelay
// dialled nfltr.xyz.
func SavedRelayEnv(getenv func(string) string) map[string]string {
	for _, k := range []string{"NFLTR_SERVER", "NFLTR_PROXY_URL"} {
		if strings.TrimSpace(getenv(k)) != "" {
			return nil
		}
	}
	saved := loadQuiet()
	server := strings.TrimSpace(saved.Server)
	if server == "" {
		return nil
	}
	env := map[string]string{"NFLTR_SERVER": server}
	if proxy := strings.TrimSpace(saved.ProxyURL); proxy != "" {
		env["NFLTR_PROXY_URL"] = proxy
	}
	return env
}

// ApplySavedRelay is what nfltr's main does before any command: it exports
// the saved relay (SavedRelayEnv) and a self-hosted relay's pinned
// certificate (relaytrust.PinEnv, else `nfltr login --relay
// --cert-sha256`), which the relay's clients in this process and its
// children trust (relaytrust.Transport, grpcclient); no other client does.
func ApplySavedRelay() {
	for k, v := range SavedRelayEnv(os.Getenv) {
		_ = os.Setenv(k, v)
	}
	if pin := RelayCertPin(os.Getenv); pin != "" {
		_ = os.Setenv(relaytrust.PinEnv, pin)
	}
}

// RelayCertPin is the pinned relay certificate this machine trusts:
// relaytrust.PinEnv, else the saved one (`nfltr login --relay
// --cert-sha256`); "" for none.
func RelayCertPin(getenv func(string) string) string {
	if pin := strings.TrimSpace(getenv(relaytrust.PinEnv)); pin != "" {
		return pin
	}
	return SavedRelayCertPin()
}

// loadQuiet reads the saved config without LoadConfig's permission
// warning: nfltr reads it before every command.
func loadQuiet() NfltrConfig {
	var cfg NfltrConfig
	if data, err := os.ReadFile(ConfigPath()); err == nil {
		_ = json.Unmarshal(data, &cfg)
	}
	return cfg
}

// savedMachineRelay sets r to the relay this machine holds a certificate for
// (`nfltr login --code-file`, which saves no key and no server);
// false when it holds none.
// ponytail: the port is the default one's or 443; a relay on another port
// is named by NFLTR_SERVER or `nfltr login --relay`.
func savedMachineRelay(r *Relay) bool {
	s, err := machinecert.Load(filepath.Dir(ConfigPath()))
	if err != nil || s.RelayHost == "" {
		return false
	}
	r.Server = net.JoinHostPort(s.RelayHost, "443")
	if machinecert.RelayHost(DefaultServer) == s.RelayHost {
		r.Server = DefaultServer
	}
	r.ProxyURL, r.Source = s.BaseURL, "machine certificate "+machinecert.CertPath(filepath.Dir(ConfigPath()))
	return true
}
