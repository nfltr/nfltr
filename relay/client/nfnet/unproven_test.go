// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// anotherAnswers serves conn as a machine that is not the one dialled: its
// certificate, then a verdict and words of its own as soon as the TLS lets it
// write. It returns how much of the client's it read.
func anotherAnswers(conn net.Conn, cfg *tls.Config) int64 {
	tc := tls.Server(conn, cfg)
	go func() { _, _ = tc.Write(append([]byte{nf1.Admitted}, "not from your peer"...)) }()
	n, _ := io.Copy(io.Discard, tc)
	return n
}

// TestAnotherCertificateGetsNoByte: a session to an address whose far end
// shows another certificate than the pinned one carries nothing either way:
// neither the proof nor the caller's first bytes leave, and no byte of the far
// end's is the caller's (relay client/nf1 mutant pin-unchecked). An address is
// how a share, a peer session and an inbox are dialled.
func TestAnotherCertificateGetsNoByte(t *testing.T) {
	t.Parallel()
	firstModes(t, func(t *testing.T, l *nf1.Listener, mode DirectMode, ctx context.Context) {
		other, _, err := nf1.Mint("relay.example:443")
		if err != nil {
			t.Fatal(err)
		}
		var read atomic.Int64
		cfg, _, _ := everyConnRelay(t, func(o *pb.TCPData, s *dataplane.Session) {
			defer s.Close() //nolint:errcheck
			if o.GetNf1Control() {
				<-s.Done()
				return
			}
			if err := l.WriteAnswer(s); err != nil {
				t.Error(err)
				return
			}
			read.Add(anotherAnswers(s, &tls.Config{MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
				Certificates: []tls.Certificate{other.Certificate()}, NextProtos: []string{nf1.ALPNFramed}}))
		})
		d := dialer(t, cfg)
		c, err := d.DialTarget(ctx, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{Direct: mode, First: []byte("the first words")})
		if err == nil {
			b, _ := io.ReadAll(io.LimitReader(c, 8))
			_ = c.Reset()
			t.Errorf("the dial succeeded, and read %q", b)
		}
		_ = d.Close()
		bubbleWait(time.Minute)
		if n := read.Load(); n != 0 {
			t.Errorf("the other end read %d bytes of the session", n)
		}
	})
}

// TestAnotherOrganisationsMachineGetsNoByte: the same for a machine dialled by
// its name: one of another organisation, with that name, in its place.
func TestAnotherOrganisationsMachineGetsNoByte(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		o, eve := newTestOrg(t), newTestOrg(t)
		cli, web := o.machine(t, "cli", "db"), eve.machine(t, "web", "web")
		a, b := net.Pipe()
		done, read := make(chan struct{}), make(chan int64, 1)
		defer close(done)
		go func() { read <- anotherAnswers(a, serverTLS(web, agent.MachineALPN("web", "pg"))); _ = a.Close() }()
		c := orgClient(b, webPG, cli, done)
		_, werr := c.Write([]byte("the first words"))
		if err := echo(c); err == nil || werr == nil {
			t.Errorf("a machine of another organisation was dialled: %v, %v", werr, err)
		}
		_ = b.Close()
		if n := <-read; n != 0 {
			t.Errorf("it read %d bytes of the session", n)
		}
	})
}
