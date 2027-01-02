// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// linkOf is a whole link to an inbox that nothing serves.
func linkOf(t *testing.T) (link, address string) {
	t.Helper()
	l, _, err := nf1.Mint("relay.test")
	must(t, err)
	address, err = capaddr.Format(l.Address())
	must(t, err)
	link, err = push.LinkInto(address)
	must(t, err)
	return link, address
}

func ownConfig(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "nfltr")
	t.Setenv("NFLTR_CONFIG", filepath.Join(dir, "nfltr.json"))
	return dir
}

func TestSendKnowsALinkFromAFile(t *testing.T) {
	//serial: sets NFLTR_CONFIG for the process
	ownConfig(t)
	link, address := linkOf(t)
	for _, c := range []struct {
		name  string
		args  []string
		into  bool
		files []string
		err   string
	}{
		{"files", []string{"a.txt", "b"}, false, []string{"a.txt", "b"}, ""},
		{"a file called nf1", []string{"nf1-notes.txt"}, false, []string{"nf1-notes.txt"}, ""},
		{"a link", []string{link, "a.txt"}, true, []string{"a.txt"}, ""},
		{"its address alone", []string{address, "a.txt"}, true, []string{"a.txt"}, ""},
		{"a link cut short", []string{link[:len(link)-9], "a.txt"}, false, nil, "to its last character"},
		{"a link to download from", []string{strings.Replace(link, "#p1.", "#g1.", 1), "a.txt"}, false, nil, "nfltr-send receive"},
		{"a link of a later version", []string{strings.Replace(link, "#p1.", "#p2.", 1), "a.txt"}, false, nil, "newer"},
		{"a link and no file", []string{link}, false, nil, "after the link"},
	} {
		g, files, err := inboxOf("", c.args)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) || strings.Contains(err.Error(), address[len(address)/2:]) {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if err != nil || (g != nil) != c.into || strings.Join(files, "|") != strings.Join(c.files, "|") {
			t.Errorf("%s: into %v, files %q, %v", c.name, g != nil, files, err)
		}
		if g != nil && g.Device != nil {
			t.Errorf("%s: a link's holder shows this device's key", c.name)
		}
	}
	if _, _, err := inboxOf("nas", []string{"a.txt"}); err == nil || !strings.Contains(err.Error(), "nfltr-send pair") {
		t.Errorf("--to an unknown inbox: %v", err)
	}
	src := offer(t)
	for _, args := range [][]string{{"--once"}, {"--keep", "k"}, {"--relay", "r.test:443"}, {"--machine-credential", "m"}} {
		var code int
		out := stderrOf(t, func() { code = sendCmd(t.Context(), append(args, link, src)) })
		if code != 1 || !strings.Contains(out, "send: "+args[0]+" is for serving files") || strings.Contains(out, address[len(address)/2:]) {
			t.Errorf("%v with a link: exit %d, %s", args, code, out)
		}
	}
}

func TestDeviceKeyIsMadeOnceAndKept(t *testing.T) {
	//serial: sets NFLTR_CONFIG for the process
	dir := ownConfig(t)
	got := make(chan push.Secret, 8)
	for range cap(got) { // first uses at once: one key
		go func() {
			k, err := loadSenderKey()
			if err != nil {
				t.Error(err)
			}
			got <- k
		}()
	}
	first := <-got
	for range cap(got) - 1 {
		if k := <-got; !bytes.Equal(k, first) {
			t.Fatal("two runs at once have two keys")
		}
	}
	if len(first) != 32 || bytes.Equal(first.Transfers(), first) || bytes.Contains(first.Device(), first.Transfers()) {
		t.Fatal("the key and what comes from it are not apart")
	}
	st, err := os.Stat(senderKeyPath())
	must(t, err)
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 { // there, as private as its directory's ACL
		t.Fatalf("send.key is %v", st.Mode())
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*")); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
	must(t, os.WriteFile(senderKeyPath(), []byte("short"), 0o600))
	if _, err := loadSenderKey(); err == nil || !strings.Contains(err.Error(), "nfltr-send pair") {
		t.Fatalf("a broken key: %v", err)
	}
}

func TestPairedInboxesByName(t *testing.T) {
	//serial: sets NFLTR_CONFIG for the process
	ownConfig(t)
	_, a := linkOf(t)
	_, b := linkOf(t)
	for _, c := range []struct{ address, want string }{{a, "nas"}, {b, "nas-2"}, {a, "nas"}, {b, "nas-2"}} { // the last two: paired again
		name, err := savePaired("nas", pairedInbox{Address: c.address, Grant: "g1", Expires: 1})
		if err != nil || name != c.want {
			t.Fatalf("%q, %v; want %s", name, err, c.want)
		}
	}
	st, err := os.Stat(pairedPath())
	must(t, err)
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 { // there, as private as its directory's ACL
		t.Fatalf("inboxes.json is %v", st.Mode())
	}
	g, _, err := inboxOf("nas-2", []string{"x"})
	if err != nil || g.Device == nil {
		t.Fatalf("--to nas-2: %+v, %v", g, err)
	}
	if to, _ := capaddr.Format(g.Address); to != b {
		t.Fatal("--to nas-2 goes to nas")
	}
	if _, _, err := inboxOf("nas-3", []string{"x"}); err == nil || !strings.Contains(err.Error(), "nas, nas-2") {
		t.Fatalf("an unknown name lists the known: %v", err)
	}
}

func TestPairSavesTheInbox(t *testing.T) {
	//serial: sets NFLTR_CONFIG and pairClient for the process
	ownConfig(t)
	old := pairClient
	t.Cleanup(func() { pairClient = old })
	synctest.Test(t, func(t *testing.T) {
		n := memnettest.NewNet(1)
		r := anonrelaytest.NewSim(t, n, "pair.sim", anonshare.Limits{Cap: 1 << 20, DayBytes: 1 << 20, PerHour: 100, Channels: 9, Sources: 9, Sessions: 9, Queued: 1 << 20}, nil)
		c := &anonshare.Client{Base: r.URL, Dial: anonshare.DialUpgrade, HTTP: n.HTTPClient()}
		var asked string
		pairClient = func(host, _ string) *anonshare.Client { asked = host; return c }
		pub, key, err := ed25519.GenerateKey(nil)
		must(t, err)
		der, err := x509.MarshalPKIXPublicKey(pub)
		must(t, err)
		a, err := capaddr.New("relay.test", der)
		must(t, err)
		address, err := capaddr.Format(a)
		must(t, err)
		texts, end := make(chan string, 1), make(chan error, 1)
		var took inboxgrant.Device
		go func() {
			end <- push.Show(t.Context(), func(ctx context.Context) (anonshare.Opened, string, error) {
				o, err := c.Open(ctx, anonshare.KindPair, 0)
				return o, "share.relay.test", err
			}, inboxgrant.Door{Name: "Anna's nas", Address: address, Key: pub}, key,
				func(q inboxgrant.QR) error { texts <- q.URL(); return nil },
				func(_ context.Context, d inboxgrant.Device) (inboxgrant.Terms, error) {
					took = d
					return inboxgrant.Terms{Grant: "g7", Expires: time.Now().Add(24 * time.Hour).Unix()}, nil
				})
		}()
		var said bytes.Buffer
		if code := pairWith(t.Context(), " "+<-texts+"\n", "phone", "", &said); code != 0 {
			t.Fatalf("exit %d: %s", code, &said)
		}
		must(t, <-end)
		if asked != "share.relay.test" || took.Name != "phone" || !strings.Contains(said.String(), "confirm on Anna's nas") || !strings.Contains(said.String(), `--to 'Anna'\''s nas' <file>`) {
			t.Fatalf("at %q took %q:\n%s", asked, took.Name, &said)
		}
		g, _, err := inboxOf("Anna's nas", []string{"x"})
		if err != nil || !g.Device.Public().(ed25519.PublicKey).Equal(took.Key) { //nolint:forcetypeassert // an Ed25519 key's
			t.Fatalf("the key it sends with is not the one it paired: %v", err)
		}
		if strings.Contains(said.String(), address) {
			t.Fatal("the address is on the screen")
		}
	})
	var out bytes.Buffer
	if code := pairWith(t.Context(), "https://ferry.nfltr.xyz/s#1", "phone", "", &out); code != 1 || !strings.Contains(out.String(), "nfltr inbox pair") {
		t.Errorf("a share's link: exit %d, %s", code, &out)
	}
}

// With nothing after it, pair takes the line on its standard input: a command
// line is visible to every user of the machine.
func TestPairReadsItsLineFromStdin(t *testing.T) {
	//serial: swaps os.Stdin and os.Stderr
	var asked bytes.Buffer
	if got := pastedPair(strings.NewReader("  https://ferry.nfltr.xyz/d#1 \nmore\n"), &asked, true); got != "https://ferry.nfltr.xyz/d#1" || !strings.HasPrefix(asked.String(), "Paste the line") {
		t.Errorf("read %q, asked %q", got, &asked)
	}
	for in, want := range map[string]string{
		"":                              "nothing was given",
		"https://ferry.nfltr.xyz/s#1\n": "nfltr inbox pair", // a share's link: what pairWith says of it
	} {
		p := filepath.Join(t.TempDir(), "in")
		must(t, os.WriteFile(p, []byte(in), 0o600))
		f, err := os.Open(p)
		must(t, err)
		was, code := os.Stdin, 0
		os.Stdin = f
		said := stderrOf(t, func() { code = pairCmd(t.Context(), nil) })
		os.Stdin = was
		_ = f.Close()
		if code != 1 || !strings.Contains(said, want) {
			t.Errorf("%q: exit %d, %s", in, code, said)
		}
	}
}

// inboxOn serves an address as serve does each session, on the sim relay, and
// returns the grant of its link.
func inboxOn(t *testing.T, serve func(net.Conn)) (push.Grant, nfnet.Config) {
	t.Helper()
	n := memnettest.NewNet(1)
	r := anonRelayOn(t, n, true)
	l, _, err := nf1.Mint("relay.test")
	must(t, err)
	if serve != nil {
		ln, err := nfnet.Listen(agenttest.WithDialRelay(t.Context(), n.Dial), nfnet.Config{Relay: "relay.test", AgentRelay: r.GRPC, Plaintext: true, Agent: "inbox", Token: r.Key}, "link", nfnet.ListenOptions{Address: l})
		must(t, err)
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go serve(c)
			}
		}()
	}
	return push.Grant{Address: l.Address(), Secret: []byte("this device's own")}, simConfig(n, r)
}

func simConfig(n *memnettest.Net, r *relaycoretest.Relay) nfnet.Config {
	return nfnet.Config{Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) { return n.Dial(ctx, "tcp", r.Proxy) }}
}

// received takes a session's transfer into dir as an inbox does, change its
// answer, and says goodbye.
func received(t *testing.T, dir string, change func(*xfer.Answer, xfer.Manifest)) func(net.Conn) {
	return func(c net.Conn) {
		if _, err := c.Write([]byte(push.RecvHello)); err != nil {
			return
		}
		if _, err := push.ReadTransfer(c); err != nil {
			return
		}
		var m xfer.Manifest
		_, _ = xfer.ReceiveFrom(t.Context(), c.(xfer.Session), xfer.Receiving{Dir: dir, K: 1,
			Manifest:  func(x xfer.Manifest) { m = x },
			Committed: func(a *xfer.Answer, _ []string) { change(a, m) }})
		_ = c.Close()
	}
}

func TestSendIntoAnInbox(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (anonRelay)
	files := offer(t)
	for name, c := range map[string]struct {
		serve    func(t *testing.T, dir string) func(net.Conn)
		code     int
		says     string
		receipts bool
	}{
		"a receipt": {func(t *testing.T, dir string) func(net.Conn) {
			return received(t, dir, func(a *xfer.Answer, m xfer.Manifest) { a.Receipt = &xfer.Receipt{ID: "0011aabb", Hash: m.Hash()} })
		}, 0, "delivered: 1 file", true},
		"no receipt": {func(t *testing.T, dir string) func(net.Conn) {
			return received(t, dir, func(*xfer.Answer, xfer.Manifest) {})
		}, int(nfnet.CodeRefused), "gave no receipt", false},
		"a receipt of other files": {func(t *testing.T, dir string) func(net.Conn) {
			return received(t, dir, func(a *xfer.Answer, _ xfer.Manifest) {
				a.Receipt = &xfer.Receipt{ID: "0011aabb", Hash: strings.Repeat("0", 64)}
			})
		}, int(nfnet.CodeRefused), "is not of these files", false},
		"a refusal": {func(t *testing.T, _ string) func(net.Conn) {
			return func(c net.Conn) {
				_, _ = c.Write([]byte(push.RecvHello))
				if _, err := push.ReadTransfer(c); err == nil {
					_ = xfer.RefuseWith(c, &xfer.Refusal{Word: "full", Message: "no room\x1b[2J"})
				}
				_, _ = io.Copy(io.Discard, c) // until the sender read it
				_ = c.Close()
			}
		}, int(nfnet.CodeRefused), `the inbox refused it: no room\x1b[2J`, false},
		"a link to receive from": {func(*testing.T, string) func(net.Conn) {
			return func(c net.Conn) { _, _ = c.Write([]byte(push.LinkHello + "and more of a file")); _ = c.Close() }
		}, int(nfnet.CodeRefused), "nfltr-send receive", false},
		"nothing there": {nil, int(nfnet.CodeNotFound), "its machine is off", false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dir := t.TempDir()
				var serve func(net.Conn)
				if c.serve != nil {
					serve = c.serve(t, dir)
				}
				g, cfg := inboxOn(t, serve)
				src, err := xfer.NewSource([]string{files})
				must(t, err)
				var out, errb bytes.Buffer
				if code := sendInto(t.Context(), cfg, nfnet.DirectOff, g, src, &out, &errb); code != c.code || !strings.Contains(errb.String(), c.says) {
					t.Fatalf("exit %d (want %d), stdout %q\n%s", code, c.code, &out, &errb)
				}
				if c.receipts != (out.String() == "0011aabb "+src.Manifest.Hash()+"\n") || !c.receipts && out.Len() != 0 {
					t.Fatalf("stdout %q", &out)
				}
			})
		})
	}
}
