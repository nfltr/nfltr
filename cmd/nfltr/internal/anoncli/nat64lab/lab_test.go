// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package nat64lab is the IPv6-only NAT64/DNS64 lab (make test-nat64):
// App Review runs iOS apps on an IPv6-only network whose way to IPv4 is
// NAT64 with DNS64. An IPv6-only client (no IPv4 address or route) shares
// 16 MiB with nfltr send and nfltr receive through an IPv4-only relay
// named by its hostname only (an A record; DNS64 synthesizes its AAAA),
// sha256 checked (client.sh). Docker with NET_ADMIN and /dev/net/tun, on
// Linux; no macOS admin.
package nat64lab

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
)

// TestNAT64Lab runs the lab (NFLTR_NAT64_LAB=1), or in the lab's relay
// container (NFLTR_NAT64_ROLE=relay) serves the relay on its IPv4 address.
func TestNAT64Lab(t *testing.T) {
	t.Parallel()
	if os.Getenv("NFLTR_NAT64_ROLE") == "relay" {
		serveRelay(t)
		return
	}
	if os.Getenv("NFLTR_NAT64_LAB") == "" {
		t.Skip("the NAT64 lab: make test-nat64 (Linux, docker with NET_ADMIN)")
	}
	if runtime.GOOS != "linux" {
		t.Skip("the NAT64 lab runs on Linux (TAYGA needs /dev/net/tun)")
	}
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.Chmod(bin, 0o755); err != nil { // the containers' users read it
		t.Fatal(err)
	}
	tags, err := os.ReadFile(filepath.Join(dir, "../../../../../scripts/nfltr-test-tags"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	env := append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
	run(t, ctx, env, "go", "test", "-c", "-o", filepath.Join(bin, "lab"), ".")
	run(t, ctx, env, "go", "build", "-tags", strings.TrimSpace(string(tags)), "-o", filepath.Join(bin, "nfltr"), "github.com/nfltr/nfltr/cmd/nfltr")
	id := "nfltr-nat64-" + strconv.Itoa(os.Getpid())
	run(t, ctx, nil, "docker", "build", "-q", "-t", id, dir)
	t.Cleanup(func() { _ = exec.Command("docker", "rmi", "-f", id).Run() })
	compose := []string{"compose", "-p", id, "-f", filepath.Join(dir, "compose.yaml")}
	cenv := append(os.Environ(), "NAT64_IMAGE="+id, "NAT64_BIN="+bin, "NAT64_DIR="+dir)
	t.Cleanup(func() {
		c := exec.Command("docker", append(compose, "down", "-v", "-t", "1")...)
		c.Env = cenv
		_ = c.Run()
	})
	logs := func() string {
		out, _ := cmd(ctx, cenv, "docker", append(compose, "logs", "--no-color")...).CombinedOutput()
		socks, _ := cmd(ctx, cenv, "docker", append(compose, "exec", "-T", "nat64", "sh", "-c", "ps -ef; ss -lnup; ip -6 addr; echo 'nameserver ::1' >/etc/resolv.conf; getent ahosts relay.nat64.test")...).CombinedOutput()
		return string(out) + "\nnat64:\n" + string(socks)
	}
	if out, err := cmd(ctx, cenv, "docker", append(compose, "up", "-d", "--wait")...).CombinedOutput(); err != nil {
		t.Fatalf("the lab did not come up: %v\n%s\n%s", err, out, logs())
	}
	out, err := cmd(ctx, cenv, "docker", append(compose, "exec", "-T", "client", "/lab/client.sh")...).CombinedOutput()
	t.Logf("client:\n%s", out)
	if err != nil {
		t.Fatalf("the share over IPv6-only through NAT64/DNS64 failed: %v\n%s", err, logs())
	}
}

// serveRelay is the relay container: the share relay on its IPv4 address
// (its network has no IPv6), its pin in /shared/pin, until the client is
// done.
func serveRelay(t *testing.T) {
	//realclock: kernel behaviour: the share over TAYGA's NAT64 tun, DNS64 and iptables in a docker lab (make test-nat64); this relay polls for the client's done file
	f := anonrelaytest.NewOn(t, anonshare.DefaultLimits, "0.0.0.0:8443")
	if err := os.WriteFile("/shared/pin.tmp", []byte(f.Pin), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename("/shared/pin.tmp", "/shared/pin"); err != nil {
		t.Fatal(err)
	}
	t.Logf("relay on %s, pin %s", f.Host, f.Pin)
	for end := time.Now().Add(15 * time.Minute); time.Now().Before(end); time.Sleep(time.Second) {
		if _, err := os.Stat("/shared/done"); err == nil {
			return
		}
	}
}

func cmd(ctx context.Context, env []string, name string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, name, args...) // #nosec G204 -- the lab's own commands
	c.Env = env
	return c
}

func run(t *testing.T, ctx context.Context, env []string, name string, args ...string) {
	t.Helper()
	if out, err := cmd(ctx, env, name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
}
