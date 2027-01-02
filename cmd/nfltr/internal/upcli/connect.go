// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"flag"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"gopkg.in/yaml.v3"
)

// connect: entries: each
// maps a local endpoint to a remote service. Its keys are tcp-connect's
// flags (_ for -) parsed by tcp-connect's own parser; target: is its
// positional argument.

// connectProcessKeys are tcp-connect flags nfltr up sets for the whole
// process, never per mapping.
var connectProcessKeys = map[string]string{
	"server":      "set for the whole process: nfltr up --http-addr or --server, or the environment",
	"tls":         "set for the whole process: RPC_TLS in the environment",
	"cert_sha256": "set for the whole process: the relay pin saved by nfltr login --relay --cert-sha256",
	"tls_cert":    "tcp-connect only: nfltr up's mappings authenticate with the machine certificate",
	"tls_key":     "tcp-connect only: nfltr up's mappings authenticate with the machine certificate",
}

func loadConnect(name string, node *yaml.Node, common Common, groupOpen bool) (*connectcli.Mapping, error) {
	fail := func(key, format string, a ...any) (*connectcli.Mapping, error) {
		return nil, &ConfigError{Service: name, Key: key, Msg: "connect mapping: " + fmt.Sprintf(format, a...)}
	}
	if !serviceNameRe.MatchString(name) {
		return fail("", "invalid name: use lowercase letters, digits and dashes")
	}
	if node.Kind != yaml.MappingNode {
		return fail("", "want { target: <where>/<service>, listen: <endpoint> }")
	}
	var c transportcli.TCPConnectConfig
	fs := transportcli.TCPConnectFlagSet(&c)
	var args []string
	if s := relayHTTP(common); s != "" {
		args = append(args, "--server="+s)
	}
	var target []string
	keys := map[string]bool{}
	for i := 0; i < len(node.Content); i += 2 {
		key, val := node.Content[i].Value, node.Content[i+1]
		if keys[key] {
			return fail(key, "set twice")
		}
		keys[key] = true
		if val.Kind != yaml.ScalarNode || val.Value == "" {
			return fail(key, "takes one value")
		}
		v, err := expandEnv(val.Value)
		if err != nil {
			return fail(key, "%v", err)
		}
		if key == "target" {
			if groupOpen && strings.HasPrefix(strings.TrimSpace(envRefRe.ReplaceAllString(val.Value, "")), capaddr.Prefix) {
				return fail(key, "holds a literal nf1 address (a secret) and the file is readable by group or others: reference it as ${ENV_VAR}, or chmod 600 the file")
			}
			target = strings.Fields(v)
			continue
		}
		if key == "inspect" {
			on, err := strconv.ParseBool(v)
			if err != nil {
				return fail(key, "want true or false")
			}
			common.NoInspect = !on
			continue
		}
		if why, ok := connectProcessKeys[key]; ok {
			return fail(key, "%s", why)
		}
		var f *flag.Flag
		if keyRe.MatchString(key) {
			f = fs.Lookup(strings.ReplaceAll(key, "_", "-"))
		}
		if f == nil {
			return fail(key, "unknown key (keys are target:, inspect: and nfltr forward's flags with _ for -)")
		}
		args = append(args, "--"+f.Name+"="+v)
	}
	switch {
	case len(target) == 0:
		return fail("target", "required: %s (%s) or an nf1 address", svcname.Form, svcname.Where)
	case !keys["listen"]:
		return fail("listen", "required: 127.0.0.1:<port>, udp:127.0.0.1:<port>, unix:<path> or pipe:<name>")
	}
	return connectMapping(name, args, target, common, fail)
}

// connectMapping is the mapping of a connect: entry's flags args and
// target (loadConnect's, or a local name's: localNameMapping); fail names
// a refusal's key.
func connectMapping(name string, args, target []string, common Common, fail func(key, format string, a ...any) (*connectcli.Mapping, error)) (*connectcli.Mapping, error) {
	parsed, err := transportcli.ParseTCPConnectArgs(append(args, target...), io.Discard)
	if err != nil {
		return fail("", "%v", err)
	}
	var udp *connectcli.UDP
	if strings.HasPrefix(parsed.Listen, "udp:") {
		if udp, err = connectcli.NewUDP(parsed.Listen, parsed.UDP); err != nil {
			return fail("", "%v", err)
		}
	}
	if parsed.Target.IsAddress() {
		// No account: the address's relay, its own trust, always end to
		// end (as nfltr forward nf1...); direct unless direct: off.
		if parsed.Plain {
			return fail("plain", "an nf1 address is always end to end encrypted")
		}
		if err := cliutil.RefusePlaintext(parsed.Target.Fixed.Address.Relay, parsed.UseTLS); err != nil {
			return fail("", "%v", err)
		}
		cfg := transportcli.AddressDialConfig(parsed.Target.Fixed.Address.Relay, parsed.UseTLS, parsed.PinCert)
		direct := transportcli.AddressDirect(parsed.DirectSet, parsed.Direct)
		return &connectcli.Mapping{Name: name, Target: parsed.Target, Listen: parsed.Listen, Direct: direct, NoInspect: common.NoInspect,
			Config: cfg, UDP: udp}, nil
	}
	if machinecli.For(parsed.Server, parsed.UseTLS, false) == nil && cliutil.TokenFile() == "" {
		return fail("", "no machine certificate for the relay: nfltr login")
	}
	org, err := transportcli.ClientOrg(parsed.Plain)
	if err != nil {
		return fail("", "%v", err)
	}
	if parsed.Org != "" && org == nil {
		return fail("org", "%v", transportcli.ErrOrgNeedsOrg)
	}
	direct, err := transportcli.ResolveDirect(parsed.DirectSet, parsed.Direct, org != nil)
	if err != nil {
		return fail("direct", "%v", err)
	}
	var names *transportcli.Names
	if parsed.Target.Fixed == nil {
		names = transportcli.NewNames(parsed.Server, parsed.UseTLS, parsed.PinCert, nil, org != nil)
		names.HoldCross(org)
	}
	return &connectcli.Mapping{Name: name, Target: parsed.Target, Names: names, Listen: parsed.Listen, Direct: direct, NoInspect: common.NoInspect,
		Config: transportcli.DialConfig(parsed.Server, parsed.UseTLS, parsed.PinCert, nil, org), UDP: udp}, nil
}

// relayHTTP is the relay's HTTP address for sessions: --http-addr's host,
// else --server (the relay serves HTTP on the same port), else "" (the
// tcp-connect default).
func relayHTTP(common Common) string {
	if common.HTTPAddr != "" {
		if u, err := url.Parse(common.HTTPAddr); err == nil && u.Host != "" {
			return u.Host
		}
		return common.HTTPAddr
	}
	return common.Server
}
