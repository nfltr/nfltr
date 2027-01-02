// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// loginRelay is `nfltr login --relay`: the one client step for a
// self-hosted relay;
// --relay hosted forgets it.
func loginRelay(relay, proxyURL, pin, codeFile, machine string, replace bool) int {
	cfg := cliconfig.LoadConfig()
	if relay == "hosted" {
		cfg.Server, cfg.ProxyURL, cfg.RelayCertSHA256 = "", "", ""
		return saveRelayConfig(cfg, "Saved relay removed: nfltr uses nfltr.xyz again")
	}
	stdin := io.Reader(os.Stdin)
	if codeFile != "" { // a relay code says the relay's URL and pin: the flags left out are its
		data, err := readCodeFile(codeFile, stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: --code-file: %v\n", err)
			return 1
		}
		codeFile, stdin = "-", bytes.NewReader(data)
		if m, err := orgcli.ParseMachineCode(data); err == nil {
			proxyURL, pin = cmp.Or(proxyURL, m.Proxy), cmp.Or(pin, m.Pin)
		}
	}
	server, err := setRelayFields(&cfg, []string{relay}, proxyURL, pin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		fmt.Fprintln(os.Stderr, "Run 'nfltr login --help' for usage.")
		return 1
	}
	if codeFile != "" {
		return enrolThenSaveRelay(cfg, codeFile, stdin, machine, replace)
	}
	return saveRelayConfig(cfg, fmt.Sprintf("Relay %s saved", server))
}

// setRelayFields validates the relay settings and stores them in cfg.
func setRelayFields(cfg *cliconfig.NfltrConfig, positional []string, proxyURL, pin string) (string, error) {
	if len(positional) != 1 || strings.TrimSpace(positional[0]) == "" {
		return "", errors.New("give the relay's gRPC address as host:port")
	}
	server := strings.TrimSpace(positional[0])
	if strings.Contains(server, "://") {
		return "", fmt.Errorf("%q: the gRPC address is host:port, without a scheme", server)
	}
	u, err := url.Parse(strings.TrimSpace(proxyURL))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("--proxy-url %q: want the relay's https://host:port (a relay code of nfltr relay machines code carries it, a bare code does not)", proxyURL)
	}
	if err := cliutil.RefusePlaintext(u.String(), true); err != nil {
		return "", fmt.Errorf("--proxy-url: %w", err)
	}
	if strings.TrimSpace(pin) != "" {
		if pin, err = relaytrust.ParsePin(pin); err != nil {
			return "", fmt.Errorf("--cert-sha256: %w", err)
		}
	}
	cfg.Server, cfg.ProxyURL, cfg.RelayCertSHA256 = server, strings.TrimRight(u.String(), "/"), pin
	return server, nil
}

func saveRelayConfig(cfg cliconfig.NfltrConfig, msg string) int {
	if err := cliconfig.SaveConfig(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "Error saving config: %v\n", err)
		return 1
	}
	fmt.Printf("%s (%s)\n", msg, cliconfig.ConfigPath())
	return 0
}

// enrolThenSaveRelay enrols this machine at the relay cfg names (its
// address, URL and pin: main applied the config as it was before this
// command), with the code in codeFile, and saves the relay only once the
// machine is enrolled there: a code that is empty or refused leaves the
// config as it was.
func enrolThenSaveRelay(cfg cliconfig.NfltrConfig, codeFile string, stdin io.Reader, machine string, replace bool) int {
	return enrolCodeFile(codeFile, stdin, os.Stdout, os.Stderr, func(c, named string, join []byte) int {
		if rc := refusedOverGood(replace); rc != 0 {
			return rc
		}
		name := ""
		if join == nil { // a relay's code: the name it says, or this machine names itself
			var err error
			if name, err = relayMachineName(machine, named, cfg.Server, "login --relay", machineNameStdin, os.Stderr); err != nil {
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				return 1
			}
		} else if machine != "" {
			fmt.Fprintln(os.Stderr, "Error: --machine names this machine with a relay's code (nfltr-relay machines code); this code carries its machine's name (nfltr machines add NAME made it): run it without --machine; nothing was changed")
			return 2
		}
		rc := enrolCodeAt(cfg, "login --relay", c, name)
		if rc == 0 && join == nil {
			codeNameNote(name, named, "login --relay", os.Stderr)
		}
		return rc
	})
}

// enrolCodeAt enrols this machine with code at the relay cfg names and
// saves that relay once the relay enrolled it, asking for name ("": the
// code's); cmd prefixes its errors.
func enrolCodeAt(cfg cliconfig.NfltrConfig, cmd, code, name string) int {
	return enrolAt(cfg, func(getenv func(string) string) int {
		return machinecli.EnrolCode(cmd, code, name, getenv, os.Stdout, os.Stderr)
	})
}

// enrolHostAt is enrolCodeAt for the machine's host name, which nobody
// typed: one given before takes a number (machinecli.EnrolCodeNumbered).
func enrolHostAt(cfg cliconfig.NfltrConfig, cmd, code, name string) int {
	return enrolAt(cfg, func(getenv func(string) string) int {
		return machinecli.EnrolCodeNumbered(cmd, code, name, getenv, os.Stdout, os.Stderr)
	})
}

// enrolAt runs enrol against the relay cfg names and saves that relay once
// the relay enrolled this machine.
func enrolAt(cfg cliconfig.NfltrConfig, enrol func(getenv func(string) string) int) int {
	relay := map[string]string{"NFLTR_SERVER": cfg.Server, "NFLTR_PROXY_URL": cfg.ProxyURL}
	getenv := func(k string) string {
		if v, ok := relay[k]; ok {
			return v
		}
		return os.Getenv(k)
	}
	// The relay's clients trust the given pin (none: the system roots), not
	// the saved one main exported: each reads relaytrust.PinEnv when built.
	_ = os.Setenv(relaytrust.PinEnv, cfg.RelayCertSHA256)
	if rc := enrol(getenv); rc != 0 {
		return rc
	}
	teststep.Here("enrol/save-relay")
	// What runs next in this process (the login's organisation of one)
	// dials the relay this machine is enrolled at now, not main's.
	_ = os.Setenv("NFLTR_SERVER", cfg.Server)
	_ = os.Setenv("NFLTR_PROXY_URL", cfg.ProxyURL)
	saved := cliconfig.LoadConfig() // the enrolment may have written it
	saved.Server, saved.ProxyURL, saved.RelayCertSHA256 = cfg.Server, cfg.ProxyURL, cfg.RelayCertSHA256
	return saveRelayConfig(saved, fmt.Sprintf("Relay %s saved", cfg.Server))
}
