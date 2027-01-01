// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package selfhostedtest

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/catcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	configcmd "github.com/nfltr/nfltr/cmd/nfltr/internal/config"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/diagnosecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/statuscli"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
)

// TestSelfHostedSetupResolvesNoOtherHost runs `nfltr-relay serve` (the
// released relay, a child process: its own lookups are nfltr-relay's to
// guard) on 127.0.0.1 and, as a machine configured with `nfltr login --relay`
// (the same start-up as nfltr's main: cliconfig.ApplySavedRelay), client
// commands: status, diagnose, pipe. Every name lookup in the process goes to a trap
// resolver. The relay is an IP address, so a self-hosted setup needs no DNS
// at all: any query is a call to some other host (nfltr.xyz, a public STUN
// server, an api-origin probe) and fails the test. The docker smoke (make
// smoke-test-private-relay) proves the same for every feature on a
// network with no way out.
func TestSelfHostedSetupResolvesNoOtherHost(t *testing.T) {
	queried := trapDNS(t)
	tmp := t.TempDir()
	for _, k := range []string{"NFLTR_SERVER", "NFLTR_PROXY_URL", "STUN_SERVER", "NFLTR_RELAY_CERT_SHA256", "AGENT_ID"} {
		t.Setenv(k, "")
	}
	t.Setenv("NFLTR_CONFIG", filepath.Join(tmp, "nfltr.json"))
	t.Setenv("HOME", tmp)

	dataDir := filepath.Join(tmp, "relay")
	var relayLog bytes.Buffer
	t.Cleanup(serveRelay(t, []string{"--data-dir", dataDir, "--listen", "127.0.0.1", "--tls-self-signed",
		"--http-port", "0"}, &relayLog))
	port := nfltrtestbin.RelayPort(t, dataDir)
	pin := nfltrtestbin.CertPin(t, dataDir)

	grpcAddr := "127.0.0.1:" + strconv.Itoa(port) // the relay's one port
	httpURL := "https://127.0.0.1:" + strconv.Itoa(port)
	// The relay named by the saved config: machine admin enrolled with the
	// data dir's single-use code (set-relay --code-file), no key anywhere.
	if rc := quiet(t, func() int {
		return configcmd.LoginCmd([]string{"--relay", grpcAddr, "--proxy-url", httpURL, "--cert-sha256", pin,
			"--code-file", filepath.Join(dataDir, nfltrtestbin.AdminCodeFile)})
	}); rc != 0 {
		t.Fatalf("login --relay --code-file rc=%d", rc)
	}
	const setup = "nfltr login --relay --code-file"
	t.Setenv("NFLTR_SERVER", "")
	t.Setenv("NFLTR_PROXY_URL", "")
	cliconfig.ApplySavedRelay() // nfltr's main, before any command
	if os.Getenv("NFLTR_SERVER") != grpcAddr {
		t.Fatalf("%s: NFLTR_SERVER=%q, want %s", setup, os.Getenv("NFLTR_SERVER"), grpcAddr)
	}
	for _, c := range []struct {
		name string
		run  func() int
		want int // -1: any exit code (the command only must not look anywhere else)
	}{
		{"status", func() int { return statuscli.StatusCmd([]string{"--quiet"}) }, 0},
		{"diagnose", func() int { return diagnosecli.Ladder([]string{"--quiet"}) }, -1},
		{"pipe", func() int { return catcli.Run["pipe"]([]string{"nobody/svc", "--open-timeout", "5s"}) }, -1},
	} {
		start := time.Now()
		rc := quiet(t, c.run)
		t.Logf("%s: %s: exit %d in %v", setup, c.name, rc, time.Since(start).Round(time.Millisecond))
		if c.want >= 0 && rc != c.want {
			t.Errorf("%s: %s: exit %d, want %d", setup, c.name, rc, c.want)
		}
		if names := queried(); len(names) > 0 {
			t.Fatalf("%s: %s looked up %q: a self-hosted setup must reach only its relay (127.0.0.1)", setup, c.name, names)
		}
	}
}

// trapDNS sends every DNS query of this process to a recorder that answers
// none (/etc/hosts names such as localhost resolve without a query).
func trapDNS(t *testing.T) func() []string {
	var mu sync.Mutex
	var names []string
	saved := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close() //nolint:errcheck
			var msg [514]byte
			n, _ := io.ReadAtLeast(server, msg[:], 2)
			if size := int(binary.BigEndian.Uint16(msg[:2])); n >= 2 && size <= n-2 {
				mu.Lock()
				names = append(names, dnsQuestion(msg[2:2+size]))
				mu.Unlock()
			}
		}()
		return client, nil
	}}
	t.Cleanup(func() { net.DefaultResolver = saved })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(names)
	}
}

// dnsQuestion is the first question's name of a DNS message.
func dnsQuestion(msg []byte) string {
	var labels []string
	for i := 12; i < len(msg) && msg[i] != 0; i += int(msg[i]) + 1 {
		end := min(i+1+int(msg[i]), len(msg))
		labels = append(labels, string(msg[i+1:end]))
	}
	return strings.Join(labels, ".")
}

// quiet runs fn with stdout and stderr sent to a file (the commands print
// to them), logged when fn returns non-zero: a failure names its cause.
func quiet(t *testing.T, fn func() int) int {
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck
	out, errOut := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = f, f
	rc := func() int {
		defer func() { os.Stdout, os.Stderr = out, errOut }()
		return fn()
	}()
	if rc != 0 {
		b, _ := os.ReadFile(f.Name())
		t.Logf("exit %d, output:\n%s", rc, b)
	}
	return rc
}
