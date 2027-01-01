// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// droppedUpload is what a machine's agent saw of a session whose relay
// lied about its end.
type droppedUpload struct {
	read    int64 // the client's bytes the agent's program read after its own half close
	err     error // how the agent's stream ended
	dropped int64 // the ciphertext bytes the relay took and passed to nobody
}

// endAckingRelay is a relay stand-in for one organisation session to the
// machine whose TLS is srv, in a testing/synctest bubble. It carries both
// directions honestly until the agent's program ended its own (hello,
// then its half close: every byte of them passed on), then drops every
// later byte of the client's. Once the client has nothing more to send
// (the bubble is idle: its upload and its end are in the relay's hands, or
// it waits for an answer to them) the relay says everything a relay can
// say: it acknowledges the client's end itself (link's ENDACK: a frame of
// the hop's, under no key of the two ends), ends the agent's direction
// toward the client cleanly and cuts the agent's stream. The agent's
// program writes hello, half-closes and reads the client's stream to its
// end. forged, if any, is written to the client first, in the clear, as
// the far end's own frame would come. tr, if any, records the relay's and
// the agent's steps (trace_confirmedend_test.go).
func endAckingRelay(t *testing.T, tr *ceTrace, srv *tls.Config, hello, forged []byte) (Config, <-chan droppedUpload) {
	t.Helper()
	return relayStandIn(t, tr, srv, hello, forged, true)
}

// relayStandIn is endAckingRelay when lies, and with no lie the same
// stand-in honest: every byte carried, the hop ended only once the agent's
// program was done.
func relayStandIn(t *testing.T, tr *ceTrace, srv *tls.Config, hello, forged []byte, lies bool) (Config, <-chan droppedUpload) {
	t.Helper()
	ln := newPipeListener()
	out := make(chan droppedUpload, 1)
	done := make(chan struct{})
	t.Cleanup(func() { _ = ln.Close(); <-done })
	go func() {
		defer close(done)
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		defer nc.Close() //nolint:errcheck
		if _, err := http.ReadRequest(bufio.NewReader(nc)); err != nil {
			return
		}
		mux, err := dataplane.Accept(context.Background(), nc, dataWindow, "allow")
		if err != nil {
			return
		}
		_ = mux.Serve(func(_ *pb.TCPData, s *dataplane.Session) {
			if s.Accept() != nil {
				return
			}
			relaySide, agentSide := net.Pipe()
			ended := make(chan struct{}) // the agent's program half-closed
			res := make(chan droppedUpload, 1)
			go func() { // the machine's honest agent
				var r droppedUpload
				defer func() { res <- r }()
				c, err := serveOrg(agentSide, srv)
				if err != nil {
					r.err = err
					close(ended)
					return
				}
				back := tr.agentDir() // the agent's direction, where the test records it
				defer func() { back.closed(c.Close()) }()
				back.write(len(hello))
				_, _ = c.Write(hello)
				back.closing()
				_ = c.CloseWrite()
				close(ended)
				r.read, r.err = io.Copy(io.Discard, tr.reader(c))
			}()
			down := make(chan struct{})
			go func() { // agent to client: every byte
				defer close(down)
				b := make([]byte, 32<<10)
				for {
					n, err := relaySide.Read(b)
					if n > 0 {
						if _, werr := s.Write(b[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
			var dropped atomic.Int64
			up := make(chan struct{})
			go func() { // client to agent: until the agent ended its direction, then to nobody
				defer close(up)
				b := make([]byte, 32<<10)
				for {
					n, err := s.Read(b)
					dropNow := false
					if lies {
						select {
						case <-ended:
							dropNow = true
						default:
						}
					}
					if dropNow {
						dropped.Add(int64(n))
						if n > 0 {
							tr.drop(n)
						}
					} else {
						_, _ = relaySide.Write(b[:n])
					}
					if err != nil {
						return
					}
				}
			}()
			<-ended
			if !lies {
				r := <-res // the agent's program read the client's stream to its end
				out <- r
				<-up // the client ended the hop
				_ = s.Close()
				_ = relaySide.Close()
				<-down
				return
			}
			synctest.Wait() // the client sent all it will send unanswered
			if len(forged) > 0 {
				tr.forge()
				_, _ = s.Write(forged)
			}
			tr.ackEnd()
			s.AckEnd() // "the far end took it"
			tr.cut("S")
			_ = s.CloseWrite() // and the agent's direction ended, as far as the client's hop says
			tr.cut("R")
			_ = relaySide.Close()
			<-down
			r := <-res
			r.dropped = dropped.Load()
			out <- r
			_ = s.Close()
			<-up
		})
	}()
	cfg := Config{Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) { return ln.DialContext(ctx) }}
	return cfg, out
}

// uploadThroughALyingRelay dials t with cfg (endAckingRelay's), reads the
// agent's hello to its end, then writes 1 MiB and closes: Close's error
// and what the agent saw.
func uploadThroughALyingRelay(t *testing.T, tr *ceTrace, cfg Config, target Target, out <-chan droppedUpload) (cerr error, payload int, r droppedUpload) {
	t.Helper()
	d := dialer(t, cfg)
	c, err := dial(t, d, target, DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if i := c.Info(); !i.E2EE {
		t.Fatalf("the session: %+v; want end to end encrypted", i)
	}
	if got, err := io.ReadAll(c); string(got) != "hello" || err != nil {
		t.Fatalf("the agent's stream: %q, %v; want hello and its clean end (the relay passes it whole)", got, err)
	}
	b := bytes.Repeat([]byte("the last megabyte of an upload. "), 1<<15) // 1 MiB
	tr.write(len(b))
	_, werr := c.Write(b)
	tr.closing()
	cerr = c.Close()
	if cerr == nil {
		cerr = werr
	}
	tr.closed(cerr)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	select {
	case r = <-out:
	case <-ctx.Done():
		t.Fatal("the relay stand-in never saw the session's end")
	}
	if r.read == int64(len(b)) {
		t.Fatalf("the agent read the whole upload (%d bytes): the stand-in dropped nothing, nothing was tested", r.read)
	}
	select { // the session's own end, a reset's linger at most, before the bubble's
	case <-c.Done():
	case <-ctx.Done():
		t.Fatal("the session was not over a minute after its Close")
	}
	return cerr, len(b), r
}

// TestRelayCannotAcknowledgeBytesItDroppedOfAnOrganisationSession:
// Conn.Close is nil only when the other end took every byte ("a program
// that exits after a nil Close lost nothing"; nfltr pipe exits 0 on it).
// A relay that drops the client's last bytes after the agent's own
// direction ended clean, and acknowledges the client's end itself, must
// not get that nil: the session is TLS between two machines' organisation
// certificates, and the acknowledgement is the relay's word. With direct
// paths off (DialOptions' zero value): the session never leaves the relay.
func TestRelayCannotAcknowledgeBytesItDroppedOfAnOrganisationSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		org := newRelayOrg(t)
		tr := newCETrace(t)
		cfg, out := endAckingRelay(t, tr, serverTLS(org.web, agent.MachineALPN("web", "echo")), []byte("hello"), nil)
		cfg.Relay, cfg.Token, cfg.Org = "relay.example:443", "key", org.cli
		cerr, n, r := uploadThroughALyingRelay(t, tr, cfg, web("echo"), out)
		if cerr == nil {
			t.Fatalf("organisation session to machine web: Write took %d bytes and Close returned nil, but web read %d of them and its stream ended with (%v): the relay dropped %d ciphertext bytes and acknowledged the session's end itself",
				n, r.read, r.err, r.dropped)
		}
	})
}

// TestRelayCannotAcknowledgeBytesItDroppedOfACrossOrganisationSession is
// the same for a session into another organisation (a vendor's engineer
// on a customer's grant, Target.Org): relayed only, and its Close is the
// customer's machine's word all the same.
func TestRelayCannotAcknowledgeBytesItDroppedOfACrossOrganisationSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		cust, vend := newTestOrg(t), newTestOrg(t)
		webID := cust.machine(t, "web", "web")
		eng := vend.machine(t, "eng", "db")
		leaf := must(eng.Certificate()).Leaf
		now := time.Now()
		grant := cust.mint(&x509.Certificate{SerialNumber: cust.serial(), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			URIs:        []*url.URL{orgid.GrantURI(cust.orgID, orgid.Grant{Request: "r-1", Who: "person:eng@vendor.example", Where: "machine:web", Service: "pg", By: "ana@example.com", VOrg: "v"})}},
			cust.iss, leaf.PublicKey, cust.issKey)
		ver := must(orgid.NewVerifier(cust.root, cust.rec, orgid.Fingerprint(cust.root), orgid.Fingerprint(cust.rec)))
		ver.Foreign()
		crl := must(x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Second), NextUpdate: now.Add(time.Hour)}, cust.iss, cust.issKey))
		ok(ver.TakeCRL(crl, cust.iss, now))
		ok(eng.TakeCrossOrg(cust.orgID, ver, cust.iss, []*x509.Certificate{grant}))
		// The customer's machine, any client certificate taken: what is tested
		// is the client's Close.
		srv := &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert, SessionTicketsDisabled: true,
			NextProtos:     []string{agent.MachineALPN("web", "pg")},
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return webID.Certificate() }}
		tr := newCETrace(t)
		cfg, out := endAckingRelay(t, tr, srv, []byte("hello"), nil)
		cfg.Relay, cfg.Token, cfg.Org = "relay.example:443", "key", eng
		cerr, n, r := uploadThroughALyingRelay(t, tr, cfg, Target{Kind: NameTarget, Where: "web", Service: "pg", Org: cust.orgID}, out)
		if cerr == nil {
			t.Fatalf("session into organisation %s: Write took %d bytes and Close returned nil, but its machine web read %d of them and its stream ended with (%v): the relay dropped %d ciphertext bytes and acknowledged the session's end itself",
				cust.orgID, n, r.read, r.err, r.dropped)
		}
	})
}

// TestRelayCannotForgeTheFarEndsAcknowledgement: the acknowledgement a
// session's Close waits for is the far machine's, a frame of the path
// layer (link pathswitch ACK: 'K' and the count of bytes taken, the end
// counted as one). A relay that dropped the upload and writes that frame
// itself, for every byte and the end, then acknowledges the stream's end
// as before, gets no nil Close either: the frame counts only inside the
// session's TLS, and what the relay wrote is no record of it.
func TestRelayCannotForgeTheFarEndsAcknowledgement(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		org := newRelayOrg(t)
		forged := binary.AppendUvarint([]byte{'K'}, 1<<20+1) // the upload's 1 MiB and its end
		tr := newCETrace(t)
		cfg, out := endAckingRelay(t, tr, serverTLS(org.web, agent.MachineALPN("web", "echo")), []byte("hello"), forged)
		cfg.Relay, cfg.Token, cfg.Org = "relay.example:443", "key", org.cli
		cerr, n, r := uploadThroughALyingRelay(t, tr, cfg, web("echo"), out)
		if cerr == nil {
			t.Fatalf("organisation session to machine web: Write took %d bytes and Close returned nil, but web read %d of them and its stream ended with (%v): the relay dropped %d ciphertext bytes and wrote the acknowledgement of them itself",
				n, r.read, r.err, r.dropped)
		}
	})
}
