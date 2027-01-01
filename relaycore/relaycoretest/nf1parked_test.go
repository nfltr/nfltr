// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaycoretest_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/spf13/viper"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

// enableParked turns the class of addresses that stay on for the relays the
// test starts.
func enableParked(t *testing.T) {
	enableNF1Anon(t, anonSettings{})
	viper.Set("nf1.parked.enabled", true)
	t.Cleanup(func() { viper.Set("nf1.parked.enabled", false) })
}

// parkedNet is a relay in memory, and the way to it of a computer whose
// address stays and of a phone that calls it. Neither has a direct path.
type parkedNet struct {
	t *testing.T
	n *memnettest.Net
	r *relaycoretest.Relay
	// said is what the relay said to the computer, in bytes.
	said atomic.Int64
}

// heard counts what is read from it.
type heard struct {
	net.Conn
	n *atomic.Int64
}

func (h heard) Read(b []byte) (int, error) {
	n, err := h.Conn.Read(b)
	h.n.Add(int64(n))
	return n, err
}

func newParkedNet(t *testing.T) *parkedNet {
	n := memnettest.NewNet(1)
	return &parkedNet{t: t, n: n, r: newRelay(t, n)}
}

func (p *parkedNet) listen(l *nf1.Listener, parked bool) (*nfnet.Listener, error) {
	ctx := agenttest.WithDialRelay(p.t.Context(), func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := p.n.Dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return heard{c, &p.said}, nil
	})
	ctx = agenttest.WithDirectNet(agenttest.WithFailingInterfaces(ctx), func() net.PacketConn {
		return p.n.ListenUDPAt(&net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 4000})
	})
	ln, err := nfnet.Listen(ctx, nfnet.Config{Relay: "relay.test", AgentRelay: p.r.GRPC, Agent: "inbox", Plaintext: true}, "inbox",
		nfnet.ListenOptions{Address: l, Direct: nfnet.DirectOn, Parked: parked})
	if err == nil {
		p.t.Cleanup(func() { _ = ln.Close() })
	}
	return ln, err
}

// echo answers each session with what it said, and is what each one was.
func (p *parkedNet) echo(ln *nfnet.Listener) <-chan bool {
	message := make(chan bool, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			message <- c.(*nfnet.Conn).Message()
			go func() {
				b, err := io.ReadAll(c)
				if err == nil {
					_, _ = c.Write(b)
				}
				_ = c.Close()
			}()
		}
	}()
	return message
}

func (p *parkedNet) dial(addr capaddr.Address, o nfnet.DialOptions) (*nfnet.Conn, error) {
	d, err := nfnet.NewDialer(nfnet.Config{Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) { return p.n.Dial(ctx, "tcp", p.r.Proxy) }})
	if err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { _ = d.Close() })
	ctx, cancel := context.WithTimeout(p.t.Context(), time.Minute)
	defer cancel()
	return d.Dial(ctx, addr.String(), o)
}

// say sends text as a small message and is the answer.
func (p *parkedNet) say(addr capaddr.Address, text []byte) ([]byte, error) {
	c, err := p.dial(addr, nfnet.DialOptions{Message: true})
	if err != nil {
		return nil, err
	}
	defer c.Close() //nolint:errcheck
	if !c.Info().NoAccount {
		p.t.Error("the dialled session does not say that its address has no account")
	}
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	if _, err := c.Write(text); err != nil {
		return nil, err
	}
	if err := c.CloseWrite(); err != nil {
		return nil, err
	}
	return io.ReadAll(c)
}

func mintAt(t *testing.T) *nf1.Listener {
	t.Helper()
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// TestParkedMessage: an address with no account that stays is there after a
// day in which nobody called, and answers a small
// message over the relay, of a message's full size and not a byte more.
func TestParkedMessage(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (no per-relay config to inject)
	synctest.Test(t, func(t *testing.T) {
		enableParked(t)
		p := newParkedNet(t)
		l := mintAt(t)
		registered := func() float64 { return classMetric(t, "nf1_parked_registration_events_total", "registered") }
		before := registered() // the process's, over every test
		ln, err := p.listen(l, true)
		if err != nil {
			t.Fatal(err)
		}
		kinds := p.echo(ln)
		time.Sleep(50 * time.Minute) // a registration lasts an hour
		if got := registered() - before; got != 1 {
			t.Errorf("registered %v times in 50 quiet minutes, want once", got)
		}
		time.Sleep(23 * time.Hour)
		full := bytes.Repeat([]byte("m"), nf1.MaxMessage)
		got, err := p.say(l.Address(), full)
		if err != nil || !bytes.Equal(got, full) {
			t.Fatalf("a message of %d bytes: %d bytes back, %v", len(full), len(got), err)
		}
		if !<-kinds {
			t.Error("the computer took the message for a session")
		}
		if _, err := p.say(l.Address(), append(full, 'm')); nfnet.CodeOf(err) != nfnet.CodeUsage {
			t.Errorf("a message over its size: %v, want %v", err, nfnet.CodeUsage)
		}
		// Everything else to such an address takes a direct path or fails.
		if _, err := p.dial(l.Address(), nfnet.DialOptions{Direct: nfnet.DirectOff}); nfnet.CodeOf(err) != nfnet.CodeDirectRequired {
			t.Errorf("a session that is to stay on the relay: %v, want %v", err, nfnet.CodeDirectRequired)
		}
	})
}

// TestParkedHeartbeat: a computer that waits hears from the relay once a
// minute, and four times on its link, the fewest a link keeps; one that serves
// a share hears each 5 seconds on both.
func TestParkedHeartbeat(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (no per-relay config to inject)
	synctest.Test(t, func(t *testing.T) {
		enableParked(t)
		quiet := func(parked bool) int64 {
			p := newParkedNet(t)
			ln, err := p.listen(mintAt(t), parked)
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Minute)
			before := p.said.Load()
			time.Sleep(30 * time.Minute)
			_ = ln.Close()
			return (p.said.Load() - before) / 30
		}
		waits, serves := quiet(true), quiet(false)
		t.Logf("the relay says %d bytes a minute to a computer that waits, %d to one that serves", waits, serves)
		if waits > serves*2/5 {
			t.Errorf("%d bytes a minute to a computer that waits, %d to one that serves: want two fifths at most", waits, serves)
		}
	})
}

// TestParkedCarriesNoFile: a caller that keeps to no size gets no further than
// the relay's budget for one session, whatever the two ends would allow.
func TestParkedCarriesNoFile(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (no per-relay config to inject)
	synctest.Test(t, func(t *testing.T) {
		enableParked(t)
		p := newParkedNet(t)
		l, err := mintAt(t).WithMessages()
		if err != nil {
			t.Fatal(err)
		}
		a, err := connectNF1Agent(t, p.n, p.r.GRPC, "", "clip", l, l.RegistrationProof(), agentservices.ParkedHeader, "1")
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		c := dialUntil(t, l.Address(), proxyOpts(p.n, p.r))
		defer c.Close() //nolint:errcheck
		cuts := classMetric(t, "nf1_parked_cut_total", "bytes")
		n, err := pump(c, 1<<20)
		if n >= 32<<10 || !isAccountRequired(err) {
			t.Errorf("%d bytes came back, then %v: want the relay's cut (account_required) within 32 KiB", n, err)
		}
		if d := classMetric(t, "nf1_parked_cut_total", "bytes") - cuts; d != 1 {
			t.Errorf("nf1_parked_cut_total{bytes} moved by %v, want 1", d)
		}
	})
}

// TestParkedOff: an operator who left the class off keeps no such address,
// and the shares' addresses are as before.
func TestParkedOff(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (no per-relay config to inject)
	synctest.Test(t, func(t *testing.T) {
		enableNF1Anon(t, anonSettings{})
		p := newParkedNet(t)
		if ln, err := p.listen(mintAt(t), true); err == nil {
			t.Errorf("an address that stays is up on a relay that keeps none: %v", ln.Addr())
		}
		l := mintAt(t)
		ln, err := p.listen(l, false)
		if err != nil {
			t.Fatal(err)
		}
		p.echo(ln)
		if _, err := p.say(l.Address(), []byte("hello")); nfnet.CodeOf(err) != nfnet.CodeDirectRequired {
			t.Errorf("a message to a computer that takes none: %v, want %v", err, nfnet.CodeDirectRequired)
		}
	})
}
