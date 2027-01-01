// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/knock"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/send/xfer"
)

// proxyDial reaches r's client port (the relay host relay.test).
func proxyDial(r *relaycoretest.Relay) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", r.Proxy)
	}
}

// serveKept serves dir under the address kept in keep (relayed: with r's
// key) until the returned stop is called; it returns the address once the
// relay holds the park.
func serveKept(t *testing.T, r *relaycoretest.Relay, dir, keep string, relayed bool) (string, func()) {
	t.Helper()
	src, err := xfer.NewSource([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	cfg := nfnet.Config{Relay: "relay.test", AgentRelay: r.GRPC, Plaintext: true, DialRelay: proxyDial(r)}
	if relayed {
		cfg.Token = r.Key
	}
	ctx, cancel := context.WithCancel(t.Context())
	pr, pw := io.Pipe()
	done := make(chan int, 1)
	stderr := os.Stderr
	go func() {
		done <- serve(ctx, cfg, nfnet.DirectOn, nil, src, false, keep, pw, stderr)
		_ = pw.Close()
	}()
	addr, err := readLine(pr)
	if err != nil {
		t.Fatalf("no address (serve exit %d): %v", <-done, err)
	}
	go func() { _, _ = io.Copy(io.Discard, pr) }()
	l, err := keptListener(keep, "relay.test")
	if err != nil {
		t.Fatal(err)
	}
	c := knockClient(cfg)
	for deadline := stalltest.NewDeadline(10 * time.Second); ; time.Sleep(20 * time.Millisecond) { //realclock: real-socket smoke (a real relay over loopback)
		if _, err := c.Pending(t.Context(), l.Address().RID, l.RegistrationProof()); err == nil {
			break
		} else if deadline.Passed() {
			t.Fatalf("the relay holds no park: %v", err)
		}
	}
	return addr, func() {
		cancel()
		select {
		case <-done:
		case <-time.After(30 * time.Second): //realclock: real-socket smoke (a real relay over loopback)
			t.Fatal("the sender did not stop")
		}
	}
}

// bigOffer is a directory with one file of n random bytes.
func bigOffer(t *testing.T, n int) (string, []byte) {
	dir := filepath.Join(t.TempDir(), "offer")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, n)
	_, _ = rand.Read(b)
	if err := os.WriteFile(filepath.Join(dir, "f.bin"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, b
}

// receiveAsync receives addr into to with --wait waitFor (relayed: no
// direct path), its exit status and messages on the channels.
func receiveAsync(t *testing.T, r *relaycoretest.Relay, addr, to string, relayed bool, waitFor time.Duration) (<-chan int, *syncBuffer) {
	tg, err := nfnet.ParseTarget(addr)
	if err != nil {
		t.Fatal(err)
	}
	mode := nfnet.DirectOn
	if relayed {
		mode = nfnet.DirectOff
	}
	cfg := nfnet.Config{Relay: tg.Address.Relay, Plaintext: true, DialRelay: proxyDial(r)}
	out := &syncBuffer{}
	code := make(chan int, 1)
	go func() { code <- receiveTo(t.Context(), out, cfg, tg, mode, to, 3, 2, false, waitFor) }()
	return code, out
}

// TestKnockWhileStoppedThenResume (spec/Knock.tla, relay-core core/knock):
// a kept share's sender stops; a receiver opens the address, finds nothing
// serving and knocks; the sender serves again, answers the knock, and the
// receiver gets the files byte-exact. On the direct path (an address
// served with no account) and on one relay (the sender's key: the relay
// carries the bytes).
func TestKnockWhileStoppedThenResume(t *testing.T) {
	//serial: sets the global viper config (anonRelay)
	for _, relayed := range []bool{false, true} {
		name := map[bool]string{false: "direct", true: "relayed"}[relayed]
		t.Run(name, func(t *testing.T) {
			r := anonRelay(t, true)
			dir, want := bigOffer(t, 3<<20)
			keep := filepath.Join(t.TempDir(), "share.json")
			addr, stop := serveKept(t, r, dir, keep, relayed)
			stop()
			to := t.TempDir()
			code, out := receiveAsync(t, r, addr, to, relayed, time.Minute)
			waitFor(t, func() bool { return strings.Contains(out.String(), "knocked") }, "the receiver knocks")
			addr2, stop2 := serveKept(t, r, dir, keep, relayed)
			defer stop2()
			if addr2 != addr {
				t.Fatalf("--keep served %s, then %s", addr, addr2)
			}
			select {
			case c := <-code:
				if c != 0 {
					t.Fatalf("receive exit %d: %s", c, out.String())
				}
			case <-time.After(90 * time.Second): //realclock: real-socket smoke (a real relay over loopback)
				t.Fatalf("the receiver did not finish: %s", out.String())
			}
			got, err := os.ReadFile(filepath.Join(to, "offer", "f.bin"))
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("landed %d bytes (%v), want %d byte-exact", len(got), err, len(want))
			}
			if !strings.Contains(out.String(), "the sender serves again; resuming") {
				t.Errorf("no resume line: %s", out.String())
			}
		})
	}
}

// TestKnockWaitEnds: a receiver waiting for a kept share's stopped sender
// past --wait exits 3 (not_found) with the next step.
func TestKnockWaitEnds(t *testing.T) {
	//serial: sets the global viper config (anonRelay)
	r := anonRelay(t, true)
	dir, _ := bigOffer(t, 1)
	keep := filepath.Join(t.TempDir(), "share.json")
	addr, stop := serveKept(t, r, dir, keep, false)
	stop()
	code, out := receiveAsync(t, r, addr, t.TempDir(), false, 500*time.Millisecond)
	if c := <-code; c != 3 || !strings.Contains(out.String(), "did not serve again within --wait 500ms") || !strings.Contains(out.String(), "receive the same address again later") {
		t.Fatalf("exit %d: %s", c, out.String())
	}
}

// TestKnockRevoke: revoke refuses without --yes (the file stays), then
// forgets the share at the relay and deletes the file; a waiting receiver
// stops waiting (the share takes no knock) and exits 3.
func TestKnockRevoke(t *testing.T) {
	//serial: sets the global viper config (anonRelay)
	r := anonRelay(t, true)
	dir, _ := bigOffer(t, 1)
	keep := filepath.Join(t.TempDir(), "share.json")
	addr, stop := serveKept(t, r, dir, keep, false)
	stop()
	code, out := receiveAsync(t, r, addr, t.TempDir(), false, time.Minute)
	waitFor(t, func() bool { return strings.Contains(out.String(), "knocked") }, "the receiver knocks")
	cfg := nfnet.Config{Plaintext: true, DialRelay: proxyDial(r)}
	var msg bytes.Buffer
	if c := revoke(t.Context(), cfg, keep, false, &msg); c != 1 || !strings.Contains(msg.String(), "nfltr-send revoke --keep "+keep+" --yes") {
		t.Fatalf("revoke without --yes: exit %d: %s", c, msg.String())
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("revoke without --yes touched the file: %v", err)
	}
	msg.Reset()
	if c := revoke(t.Context(), cfg, keep, true, &msg); c != 0 || !strings.Contains(msg.String(), "revoked") {
		t.Fatalf("revoke: exit %d: %s", c, msg.String())
	}
	if _, err := os.Stat(keep); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the file stays after revoke: %v", err)
	}
	select {
	case c := <-code:
		if c != 3 {
			t.Fatalf("receive exit %d, want 3: %s", c, out.String())
		}
	case <-time.After(60 * time.Second): //realclock: real-socket smoke (a real relay over loopback)
		t.Fatalf("the receiver still waits after revoke: %s", out.String())
	}
	tg, _ := nfnet.ParseTarget(addr)
	if _, _, err := knockClient(nfnet.Config{Relay: "relay.test", Plaintext: true, DialRelay: proxyDial(r)}).Knock(t.Context(), tg.Address.RID); !errors.Is(err, knock.ErrNoShare) {
		t.Fatalf("knock after revoke: %v, want ErrNoShare", err)
	}
	msg.Reset()
	if c := revoke(t.Context(), cfg, keep, true, &msg); c != 1 || !strings.Contains(msg.String(), "nothing to revoke") {
		t.Fatalf("revoke again: exit %d: %s", c, msg.String())
	}
}

// TestKeepAnotherRelayRefused: a kept file made for another relay is
// refused before anything is served, naming the flag that serves it.
func TestKeepAnotherRelayRefused(t *testing.T) {
	t.Parallel()
	keep := filepath.Join(t.TempDir(), "share.json")
	if _, err := keptListener(keep, "other.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := keptListener(keep, "relay.test"); err == nil || !strings.Contains(err.Error(), "--relay other.test:443") {
		t.Fatalf("another relay's file: %v", err)
	}
	if fi, err := os.Stat(keep); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("kept file mode: %v, %v", fi, err)
	}
}

// TestNotKeptDoesNotWait: an address nobody kept (send without --keep)
// that nothing serves exits 3 as before, without waiting.
func TestNotKeptDoesNotWait(t *testing.T) {
	//serial: sets the global viper config (anonRelay)
	r := anonRelay(t, true)
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	t0 := stalltest.Start(t)
	code, out := receiveAsync(t, r, l.Address().String(), t.TempDir(), false, time.Hour)
	if c := <-code; c != 3 || strings.Contains(out.String(), "knocked") {
		t.Fatalf("exit %d: %s", c, out.String())
	}
	if el := t0.Ran(); el > 30*time.Second {
		t.Errorf("exit 3 after %v", el)
	}
}

// waitFor polls cond up to 30 s.
func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !cond(); time.Sleep(20 * time.Millisecond) { //realclock: real-socket smoke (a real relay over loopback)
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within 30 s", what)
		}
	}
}
