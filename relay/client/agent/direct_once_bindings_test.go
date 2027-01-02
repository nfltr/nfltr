// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

// The bindings spec/proverif/direct_once.pv adds (BIND:once.*: a
// session's path layer over per-epoch channels, each byte sealed once on a
// direct path; an nf1 session's, and BIND:once.org.* an organisation's),
// against the real code on direct_nf1_test.go's rig (direct_test.go's for
// an organisation): each row changes one field
// of an honest message, as a relay that owns the path can, and requires a
// refusal. `make spec-bindings`.

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"net"
	"os"
	"regexp"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/internal/modelbind"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/tlsend"
)

const directOnceModel = "../../spec/proverif/direct_once.pv"

// openMark is a relayed session to the rig's address with mark as its
// first byte after the answer (checked): the relay's own stream.
func (r *nf1Rig) openMark(t *testing.T, mark byte) net.Conn {
	t.Helper()
	raw, err := r.open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nf1.ReadAnswer(raw, r.lis.Address()); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Write([]byte{mark}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	return raw
}

// relayReattach is a re-attach the relay runs itself (it holds no
// session key but every public value): its own TLS to the address's
// listener, then an OPEN of epoch 2 resuming at rcvd carrying tok(x) (x:
// its handshake's exporter). It returns the stream after the OPEN.
func (r *nf1Rig) relayReattach(t *testing.T, rcvd uint64, tok func(x []byte) []byte) *tlsend.Conn {
	t.Helper()
	tc := tlsend.Client(r.openMark(t, nf1MarkAttach), nf1ReattachClientTLS(r.lis.Address()))
	if err := tc.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	x, err := reattachKey(tc.ConnectionState())
	if err != nil {
		t.Fatal(err)
	}
	writeOpen(t, tc, rcvd, tok(x))
	return tc
}

// writeOpen writes an OPEN of epoch 2 resuming at rcvd carrying token on
// s (link pathswitch WIRE.md: O epoch rcvd flags toklen token).
func writeOpen(t *testing.T, s io.Writer, rcvd uint64, token []byte) {
	t.Helper()
	b := binary.AppendUvarint(binary.AppendUvarint([]byte{'O'}, 2), rcvd)
	b = append(binary.AppendUvarint(append(b, 0), uint64(len(token))), token...)
	if _, err := s.Write(b); err != nil {
		t.Fatal(err)
	}
}

// refusedAttach requires s to be refused within 5 s: ended (an ABORT, a
// reset, an end) with fewer bytes than the agent's token, never attached.
func refusedAttach(t *testing.T, what string, s net.Conn) {
	t.Helper()
	_ = stalltest.SetReadDeadline(s, 5*time.Second)
	b, err := io.ReadAll(io.LimitReader(s, 64))
	if errors.Is(err, os.ErrDeadlineExceeded) || len(b) >= directKeyLen {
		t.Fatalf("%s: the agent answered %d bytes (%v) and kept the stream, want a refusal", what, len(b), err)
	}
}

// agentToken requires s to start with the agent's token for epoch 2 over
// x: the row's honest case, so that its refusal is the field's.
func agentToken(t *testing.T, s io.Reader, key, x []byte) {
	t.Helper()
	got := make([]byte, directKeyLen)
	if _, err := io.ReadFull(s, got); err != nil || string(got) != string(pathToken(key, roleServer, 2, x)) {
		t.Fatalf("the honest re-attach got %x, %v: want the agent's token", got, err)
	}
}

// onceRig is a framed nf1 session that stays relayed (the agent's direct
// socket closed: no punch answers), its token key and events.
func onceRig(t *testing.T) (*nf1Rig, *DirectSession, *nf1Conn, []byte, chan PathEvent) {
	t.Helper()
	r := relayedNF1Rig(t)
	ds, tc := r.handshake(t)
	key, err := sessionKey(tc.ConnectionState())
	if err != nil {
		t.Fatal(err)
	}
	events := r.run(t, ds, tc)
	waitPath(t, events, PathRelayed) // the punch's failure: no punch outlives the row
	return r, ds, tc, key, events
}

// relayedNF1Rig is newNF1Rig (in memory: its row runs in a synctest
// bubble) whose punches find no answer within 200 ms.
func relayedNF1Rig(t *testing.T) *nf1Rig {
	t.Helper()
	r := newNF1Rig(t, DirectOn, rigMem)
	_ = r.l.targets.services.direct.ep.Close()
	r.d.punchBound = 200 * time.Millisecond
	return r
}

var directOnceBindings = map[string]func(t *testing.T){
	// The word that the machine no longer holds the session is taken only
	// whole, inside the re-attach's own TLS, from the session's machine or
	// address: not in the clear, under another certificate or key, or cut.
	"once.refusal": func(t *testing.T) {
		refusalFromTheRelay(t)
		refusalUnderAnotherKey(t)
	},
	// The OPEN of a re-attach is taken only with the token over the
	// channel it came on: the honest client's token for another channel
	// (the relay replays it on its own re-attach) attaches nothing; the
	// token over the relay's own channel would (the session key is the
	// secret the relay lacks; here the test holds it).
	"once.channel": func(t *testing.T) {
		r, ds, tc, key, _ := onceRig(t)
		other := r.relayReattach(t, 0, func([]byte) []byte { return pathToken(key, roleClient, 2, []byte("another channel's exporter......")) })
		refusedAttach(t, "a token over another channel", other)
		echo(t, tc, 64<<10, func() {})
		var x []byte
		// It resumes where the client is: the echo's bytes and its END (at
		// 0 it is outside the agent's window once the client's ACK is in).
		own := r.relayReattach(t, 64<<10+1, func(e []byte) []byte { x = e; return pathToken(key, roleClient, 2, e) })
		agentToken(t, own, key, x)
		ds.c.Abort()
	},
	// Every frame of a relayed epoch is inside its channel's AEAD: a relay
	// that changes one byte of the session's stream (a frame's offset or
	// bytes) cuts that epoch (a TLS error), which the session resumes on a
	// re-attach; no changed byte is taken.
	"once.offset": func(t *testing.T) {
		r := relayedNF1Rig(t)
		raw, err := r.open(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := nf1.ReadAnswer(raw, r.lis.Address()); err != nil {
			t.Fatal(err)
		}
		flip := &flipConn{Conn: raw, at: 40 << 10}
		w, bind := tlsend.Wrap(flip)
		ttc, verdict, err := nf1.ClientTLSFramed(t.Context(), w, r.lis.Address())
		if err == nil {
			err = verdict()
		}
		if err != nil {
			t.Fatal(err)
		}
		ds := r.d.Start(raw, bind(ttc))
		tc := &nf1Conn{psConn: ds.nc, tls: firstTLS(t, ds)}
		t.Cleanup(func() { _ = tc.Close() })
		events := r.run(t, ds, tc)
		waitPath(t, events, PathRelayed) // the punch's failure, before the flip
		echo(t, tc, 256<<10, func() {})
		if !flip.flipped.Load() {
			t.Fatal("no byte changed")
		}
		for e := waitPath(t, events, PathRelayed); e.Reason != ReasonRelayLost; e = waitPath(t, events, PathRelayed) {
		}
	},
	// A relayed re-attach is a fresh TLS handshake to the pinned key: one
	// answered under another key (the relay routes it to another holder,
	// the honest answer replayed) is refused by the client; and the agent
	// takes no token over the session's own TLS (its key continued).
	"once.reattach": func(t *testing.T) {
		r, ds, tc, key, _ := onceRig(t)
		other, _, err := nf1.Mint("relay.example")
		if err != nil {
			t.Fatal(err)
		}
		a, b := tcpPair(t)
		go func() {
			_ = honestAnswer(t, r).WriteAnswer(b)
			_, _ = io.ReadFull(b, make([]byte, 1))
			_ = tls.Server(b, nf1ReattachTLS(other)).Handshake()
			_ = b.Close()
		}()
		p := &directPair{nf1: &NF1Route{Addr: r.lis.Address(), Open: func(context.Context) (net.Conn, error) { return a, nil }}}
		if _, _, err := r.d.nf1Reattach(t.Context(), p, key, new(atomic.Bool), nil); !errors.Is(err, capaddr.ErrPin) {
			t.Fatalf("a re-attach under another key: %v, want %v", err, capaddr.ErrPin)
		}
		x0, err := reattachKey(tc.ConnectionState())
		if err != nil {
			t.Fatal(err)
		}
		cont := r.relayReattach(t, 0, func([]byte) []byte { return pathToken(key, roleClient, 2, x0) })
		refusedAttach(t, "a token over the session's own TLS", cont)
		echo(t, tc, 64<<10, func() {})
		ds.c.Abort()
	},
	// No channel is dropped on a word from the path: the agent refuses a
	// session framed outside its TLS (a path frame after the answer) and
	// a re-attach without its TLS (a plain OPEN after the mark, the
	// honest relayed token), and the client's re-attach starts its TLS
	// whatever the stream answers.
	"once.plain": func(t *testing.T) {
		r, _, tc, key, _ := onceRig(t)
		framed := r.openMark(t, 'D') // a DATA frame's first byte (WIRE.md)
		refusedAttach(t, "a session framed outside its TLS", framed)
		plain := r.openMark(t, nf1MarkAttach)
		writeOpen(t, plain, 0, pathToken(key, roleClient, 2, nil))
		refusedAttach(t, "a re-attach without its TLS", plain)
		echo(t, tc, 64<<10, func() {})
		a, b := tcpPair(t)
		sent := make(chan []byte, 1)
		go func() {
			_ = honestAnswer(t, r).WriteAnswer(b)
			buf := make([]byte, 2)
			_, _ = io.ReadFull(b, buf)
			sent <- buf
			_, _ = b.Write([]byte{'R', 0, 0, 0}) // a RESUME's look, no TLS
			_ = b.Close()
		}()
		p := &directPair{nf1: &NF1Route{Addr: r.lis.Address(), Open: func(context.Context) (net.Conn, error) { return a, nil }}}
		if _, _, err := r.d.nf1Reattach(t.Context(), p, key, new(atomic.Bool), nil); err == nil {
			t.Fatal("the client re-attached on a stream that ran no TLS")
		}
		if b := <-sent; b[0] != nf1MarkAttach || b[1] != tlsRecordHandshake {
			t.Fatalf("the client's re-attach began %x, want the mark and a ClientHello", b)
		}
	},
}

// honestAnswer is the rig's listener as its agent answers (WithDirect):
// a relay replays that answer.
func honestAnswer(t *testing.T, r *nf1Rig) *nf1.Listener {
	l, err := r.lis.WithDirect()
	if err != nil {
		t.Error(err)
	}
	return l
}

// flipConn changes one byte of what is written at offset at: a relay's
// edit of the session's stream.
type flipConn struct {
	net.Conn
	n, at   int
	flipped atomic.Bool
}

func (c *flipConn) Write(p []byte) (int, error) {
	if c.n <= c.at && c.at < c.n+len(p) && !c.flipped.Load() {
		q := slices.Clone(p)
		q[c.at-c.n] ^= 0x40
		c.flipped.Store(true)
		p = q
	}
	c.n += len(p)
	return c.Conn.Write(p)
}

// The organisation variant's rows (direct_once.pv "Organisation
// sessions"), on direct_test.go's rig: a session on a direct path, and
// what a relay, or a machine of the organisation that the service does not
// admit, can put on a relayed stream.
func init() {
	maps.Copy(directOnceBindings, map[string]func(t *testing.T){
		// A path frame is taken only inside a channel: the session's own
		// OPEN for the next epoch, in the clear on the reserved service's
		// stream, attaches nothing.
		// And on the session's first stream both ends run the path layer
		// on the TLS, never under it: a session that stays relayed carries
		// its bytes.
		"once.org.tls": func(t *testing.T) {
			clearOpenAttachesNothing(t)
			r := newDirectRig(t, DirectOff, rigMem)
			_, tc, _ := r.session(t)
			echo(t, tc, 64<<10, func() {})
		},
		// Inside a re-attach's own TLS the OPEN's token must be over that
		// handshake's exporter: the session's token over no channel, or
		// over another, attaches nothing; over this one it attaches, and
		// the agent's token for it comes before any frame.
		"once.org.reattach": func(t *testing.T) {
			r, ds, _, key := orgOnceRig(t)
			sess := r.agentSession(t, key)
			epoch := ds.c.Epoch() + 1
			for what, x := range map[string][]byte{"over no channel": nil, "over another channel": []byte("another channel's exporter......")} {
				st := r.orgReattachTLS(t, r.client.cert, orgReattachALPN)
				if _, err := st.Write(clearOpen(epoch, pathToken(key, roleClient, epoch, x))); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if got := sess.c.Epoch(); got >= epoch {
					t.Fatalf("a token %s attached the stream: the agent's session is at epoch %d", what, got)
				}
			}
			// The re-attach ends the session's own stream: its client would
			// fall back at once, to the epoch after, and take this stream.
			r.noOpen.Store(true)
			defer r.noOpen.Store(false) // the rig ends the session: its client attaches again
			st := r.orgReattachTLS(t, r.client.cert, orgReattachALPN)
			x, err := reattachKey(st.ConnectionState())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.Write(clearOpen(epoch, pathToken(key, roleClient, epoch, x))); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, directKeyLen)
			if _, err := io.ReadFull(st, got); err != nil || string(got) != string(pathToken(key, roleServer, epoch, x)) {
				t.Fatalf("the honest re-attach got %x, %v: want the agent's token first", got, err)
			}
			if sess.c.Epoch() != epoch {
				t.Fatalf("the honest re-attach left the agent's session at epoch %d, want %d", sess.c.Epoch(), epoch)
			}
		},
		// Both certificates on a re-attach: the agent takes none from a
		// machine of the organisation the service does not admit, the
		// session's token and all; the client takes none answered by
		// another machine than the session's.
		"once.org.cert": func(t *testing.T) {
			r, ds, _, key := orgOnceRig(t)
			sess := r.agentSession(t, key)
			epoch := ds.c.Epoch() + 1
			eve := r.client.o.machine(t, "eve", []string{"guests"}, time.Hour, false)
			raw, err := r.open(t, DirectServiceName)
			if err != nil {
				t.Fatal(err)
			}
			cfg := r.d.punchTLS(&directPair{machine: "web"})
			cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &eve, nil }
			BindServiceTLS(cfg, orgReattachALPN)
			st := tlsend.Client(raw, cfg)
			if st.Handshake() == nil { // TLS 1.3: the agent's verdict on the client comes after
				if x, err := reattachKey(st.ConnectionState()); err == nil {
					_, _ = st.Write(clearOpen(epoch, pathToken(key, roleClient, epoch, x)))
				}
			}
			synctest.Wait()
			if got := sess.c.Epoch(); got >= epoch {
				t.Fatalf("a re-attach under a certificate the service does not admit attached: the agent's session is at epoch %d", got)
			}
			// the client: a re-attach answered under another machine's certificate
			cs, ss := net.Pipe()
			defer cs.Close() //nolint:errcheck
			go func() {
				defer ss.Close() //nolint:errcheck
				_ = tls.Server(ss, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{eve}, ClientAuth: tls.RequireAnyClientCert, NextProtos: []string{orgReattachALPN}}).Handshake()
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			r.d.cfg.Relayed = func(context.Context, string) (net.Conn, error) { return cs, nil }
			if _, _, err := r.d.orgReattach(ctx, "web", "web", key, new(atomic.Bool), nil); err == nil {
				t.Fatal("the client took a re-attach answered under another machine's certificate")
			}
		},
		// A re-attach is named in its handshake: the service's acceptor
		// takes none (it would serve the OPEN as a session's bytes), and
		// the re-attach's acceptor takes no session's.
		"once.org.alpn": func(t *testing.T) {
			r, ds, _, key := orgOnceRig(t)
			sess := r.agentSession(t, key)
			epoch := ds.c.Epoch() + 1
			for what, to := range map[string][2]string{
				"a re-attach on the service's stream":           {r.svc, orgReattachALPN},
				"the service's session on the re-attach stream": {DirectServiceName, r.alpn},
			} {
				raw, err := r.open(t, to[0])
				if err != nil {
					t.Fatal(err)
				}
				cfg := r.d.punchTLS(&directPair{machine: "web"})
				BindServiceTLS(cfg, to[1])
				st := tlsend.Client(raw, cfg)
				if st.Handshake() == nil {
					x, _ := reattachKey(st.ConnectionState())
					_, _ = st.Write(clearOpen(epoch, pathToken(key, roleClient, epoch, x)))
					_ = stalltest.SetReadDeadline(st, 5*time.Second)
					if n, err := st.Read(make([]byte, 1)); err == nil || n > 0 || errors.Is(err, os.ErrDeadlineExceeded) {
						t.Fatalf("%s: the agent kept it (read %d, %v), want a refusal", what, n, err)
					}
				}
				synctest.Wait()
				if got := sess.c.Epoch(); got >= epoch {
					t.Fatalf("%s attached: the agent's session is at epoch %d", what, got)
				}
			}
		},
	})
}

// orgReattachTLS is a relayed re-attach's TLS to the rig's agent under
// cert and proto, its handshake done.
func (r *directRig) orgReattachTLS(t *testing.T, cert tls.Certificate, proto string) *tlsend.Conn {
	t.Helper()
	raw, err := r.open(t, DirectServiceName)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	cfg := r.d.punchTLS(&directPair{machine: "web"})
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }
	BindServiceTLS(cfg, proto)
	st := tlsend.Client(raw, cfg)
	if err := st.Handshake(); err != nil {
		t.Fatalf("the re-attach's handshake: %v", err)
	}
	return st
}

// TestDirectOnceModelBindings runs every row, and fails when the model's
// BIND:once ids and the rows differ.
func TestDirectOnceModelBindings(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile(directOnceModel)
	if err != nil {
		t.Fatal(err)
	}
	rows := slices.Sorted(maps.Keys(directOnceBindings))
	if err := modelbind.Check(src, regexp.MustCompile(`BIND:(once\.[a-z0-9.]+)`), rows); err != nil {
		t.Fatalf("%s: %v", directOnceModel, err)
	}
	for _, id := range rows {
		t.Run(id, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				directOnceBindings[id](t)
			})
		})
	}
}
