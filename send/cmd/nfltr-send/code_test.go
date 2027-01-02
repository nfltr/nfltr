// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	"github.com/nfltr/nfltr/send/share"
	"github.com/nfltr/nfltr/send/xfer"
	"github.com/spf13/viper"
)

// codeLab is a share relay's box and an nf1 relay on one simulated
// network, the code's claim reaching the box through it.
var codeLab struct {
	once sync.Once
	mu   sync.Mutex
	box  *anonrelaytest.Relay // the box the built-in list's relay 1 maps to (one test at a time: TestReceiveCode)
	n    *memnettest.Net
}

func codeNet(t *testing.T) (*memnettest.Net, *anonrelaytest.Relay, *relaycoretest.Relay) {
	// On every call, not in codeLab.once: a serial test's anonRelay cleanup
	// clears these keys.
	viper.Set("nf1.enabled", true)
	viper.Set("nf1.hosts", []string{"relay.test"})
	viper.Set("nf1.anon.enabled", true)
	codeLab.once.Do(func() {
		// An unbound anonymous leg's budget, in this sim where the box
		// relay and the nf1 relay are apart (in one relay the BIND budgets
		// the leg as the box's, nf1anon BindShares): room for the files.
		viper.Set("nf1.anon.leg_bytes", 1<<30)
		viper.Set("nf1.anon.leg_time", 24*time.Hour)
		viper.Set("nf1.anon.bucket_bytes", 1<<30)
		viper.Set("nf1.anon.bucket_rate", 1e12)
		shareRelay = func() string { return "" }
		shareClient = func(base, pin string) *anonshare.Client {
			codeLab.mu.Lock()
			defer codeLab.mu.Unlock()
			if codeLab.box == nil || base != "https://ferry-r1.nfltr.xyz" {
				return &anonshare.Client{Base: base, Pin: pin}
			}
			return &anonshare.Client{Base: codeLab.box.URL, Dial: anonshare.DialUpgrade, HTTP: codeLab.n.HTTPClient()}
		}
	})
	nf1Relay := shareNF1Relay
	shareNF1Relay = func(string) string { return "relay.test" }
	t.Cleanup(func() { shareNF1Relay = nf1Relay })
	n := memnettest.NewNet(1)
	box := anonrelaytest.NewSim(t, n, "share.sim", anonshare.Limits{Cap: 1 << 30, DayBytes: 1 << 30, PerHour: 100, Channels: 9, Sources: 9, Sessions: 9, Queued: 1 << 30}, nil)
	box.RV.NF1Hosts = []string{"relay.test"}
	codeLab.mu.Lock()
	codeLab.box, codeLab.n = box, n
	codeLab.mu.Unlock()
	t.Cleanup(func() { codeLab.mu.Lock(); codeLab.box = nil; codeLab.mu.Unlock() })
	return n, box, relaycoretest.NewSim(t, n, "10.0.0.1")
}

// shareSender opens a share of dir at box, serves its one transfer on a
// bound nf1 address and returns the code (its relay digits 01: the
// built-in list's relay 1, which the test's shareClient maps to box).
func shareSender(t *testing.T, ctx context.Context, n *memnettest.Net, box *anonrelaytest.Relay, r *relaycoretest.Relay, dir string) (code string, served chan error) {
	t.Helper()
	c := &anonshare.Client{Base: box.URL, Dial: anonshare.DialUpgrade, HTTP: n.HTTPClient(), At: anonshare.At{Relay: 1, Digits: 2}}
	o, err := c.Open(ctx, anonshare.KindShare, 1<<20)
	must(t, err)
	code, pw, err := anonshare.NewCode(strconv.Itoa(o.Channel) + "01")
	must(t, err)
	mb := o.Mailbox.(*anonshare.HTTPMailbox)
	t.Cleanup(func() { _ = mb.Close() })
	a, _, err := nf1.Mint("relay.test")
	must(t, err)
	sctx := agenttest.WithDialRelay(ctx, n.Dial)
	ln, err := nfnet.Listen(sctx, nfnet.Config{Relay: "relay.test", AgentRelay: r.GRPC, Plaintext: true, Agent: "send-code"}, "send", nfnet.ListenOptions{Address: a, Share: true})
	must(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	src, err := xfer.NewSource([]string{dir})
	must(t, err)
	served = make(chan error, 1)
	go func() {
		s, err := share.Offer(ctx, anonshare.NewSender(anonshare.Secret{Kind: anonshare.KindShare, SID: o.SID, Password: pw, Form: anonshare.FormWords}, time.Now(), nil), mb, a)
		if err != nil {
			served <- err
			return
		}
		for {
			c, err := ln.Accept()
			if err != nil {
				served <- err
				return
			}
			w := share.Watch(c)
			ans, _, err := src.ServeContext(ctx, w, xfer.Serving{})
			_ = w.Close()
			if err == nil && ans.OK && !ans.Part { // the verdict: the address burns
				_ = ln.Close()
				served <- s.Close(ctx, anonshare.ReasonDone)
				return
			}
		}
	}()
	return code, served
}

// TestReceiveCode: nfltr-send receive takes a share code: the claim and
// the exchange give the transfer's nf1 address, and the transfer runs on
// nfltr-send's own receive (relayed, the sender with no account). A wrong
// code fails first with one line naming the next step.
func TestReceiveCode(t *testing.T) {
	//serial: maps the built-in list's relay 1 to this test's sim box (shareClient)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		n, box, r := codeNet(t)
		dir := filepath.Join(t.TempDir(), "offer")
		must(t, os.MkdirAll(dir, 0o755))
		must(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("sent by code\n"), 0o644))
		// A code no share has fails with one line naming the next step.
		var out bytes.Buffer
		exit := receiveCode(ctx, &out, nfnet.Config{Plaintext: true}, "701-abandon-ability-able", nfnet.DirectOff, t.TempDir(), 1, 1, false)
		if exit == 0 || !strings.Contains(out.String(), "ask the sender") || strings.Count(strings.TrimSpace(out.String()), "\n") != 0 {
			t.Fatalf("a wrong code: exit %d, %q: want one line naming the next step", exit, out.String())
		}
		code, served := shareSender(t, ctx, n, box, r, dir)
		to := t.TempDir()
		cfg := nfnet.Config{Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) { return n.Dial(ctx, "tcp", r.Proxy) }}
		out.Reset()
		if exit := receiveCode(ctx, &out, cfg, code, nfnet.DirectOff, to, 3, 1, false); exit != 0 {
			t.Fatalf("receive <code> exit %d: %s", exit, out.String())
		}
		b, err := os.ReadFile(filepath.Join(to, "offer", "a.txt"))
		if err != nil || string(b) != "sent by code\n" {
			t.Fatalf("landed %q, %v", b, err)
		}
		if err := <-served; err != nil {
			t.Fatalf("sender: %v", err)
		}
	})
}
