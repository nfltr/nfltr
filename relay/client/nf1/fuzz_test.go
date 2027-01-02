// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/capaddr"
)

// countReader counts the bytes read through it.
type countReader struct {
	r io.Reader
	n int
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// fuzzListeners are real listeners, one per signed hint set.
func fuzzListeners(f *testing.F) []*Listener {
	l, _, err := Mint(relay)
	if err != nil {
		f.Fatal(err)
	}
	ls := []*Listener{l}
	for _, with := range []func(*Listener) (*Listener, error){(*Listener).WithDirect, (*Listener).WithDatagram, (*Listener).WithAnonymous, (*Listener).WithBrowser} {
		w, err := with(l)
		if err != nil {
			f.Fatal(err)
		}
		ls = append(ls, w)
	}
	return ls
}

// FuzzReadAnswer feeds the first bytes of a session, the rendezvous
// answer frame the serving agent (through the relay) sends a client, to
// readAnswer: no panic; an accepted frame is at most MaxAnswer bytes, and
// a refusal reads at most the next field's 2-byte length past it; a refusal
// returns no field; an accepted frame is exactly the bytes it consumed,
// re-encoded by appendAnswer (the frame is canonical, nothing after it is
// read).
func FuzzReadAnswer(f *testing.F) {
	for _, l := range fuzzListeners(f) {
		f.Add(appendAnswer(nil, l.spki, l.rec, l.hints))
	}
	f.Add(appendAnswer(nil, nil, nil, nil))
	f.Add(appendAnswer(nil, make([]byte, MaxAnswer-10), nil, nil))
	f.Add(appendAnswer(nil, make([]byte, MaxAnswer-9), nil, nil))
	f.Add([]byte("nf1x"))
	f.Add([]byte("nf1a\x00"))
	f.Add([]byte("nf1a\xff\xff"))
	f.Fuzz(func(t *testing.T, wire []byte) {
		c := &countReader{r: bytes.NewReader(wire)}
		spki, rec, hints, err := readAnswer(c)
		if c.n > MaxAnswer+2 || err == nil && c.n > MaxAnswer {
			t.Fatalf("read %d bytes (%v), limit %d", c.n, err, MaxAnswer)
		}
		if err != nil {
			if spki != nil || rec != nil || hints != nil {
				t.Fatalf("refusal %v with fields %x %x %x", err, spki, rec, hints)
			}
			return
		}
		if again := appendAnswer(nil, spki, rec, hints); !bytes.Equal(again, wire[:c.n]) {
			t.Fatalf("consumed %x, re-encodes as %x", wire[:c.n], again)
		}
	})
}

// FuzzCheckKind feeds the hints of an answer (signed by the record, but
// any bytes to this check) to CheckKind and hasHint: no panic; exactly one
// of the two dial kinds passes, the datagram one exactly when "u1" is a
// whole comma-separated flag; appending ",u1" makes a datagram dial pass.
func FuzzCheckKind(f *testing.F) {
	for _, l := range fuzzListeners(f) {
		f.Add(l.hints)
	}
	for _, h := range []string{"", "u1", "u1,", ",u1", "u10", "xu1", "d2,u1,a1,b1", "u", ",,"} {
		f.Add([]byte(h))
	}
	f.Fuzz(func(t *testing.T, hints []byte) {
		stream, datagram := CheckKind(hints, false) == nil, CheckKind(hints, true) == nil
		if stream == datagram {
			t.Fatalf("%q: stream %v datagram %v; want exactly one", hints, stream, datagram)
		}
		want := false
		for _, flag := range strings.Split(string(hints), ",") {
			want = want || flag == HintDatagram
		}
		if datagram != want {
			t.Fatalf("%q: datagram %v, want %v", hints, datagram, want)
		}
		if CheckKind(append(append([]byte(nil), hints...), ","+HintDatagram...), true) != nil {
			t.Fatalf("%q,u1: refused a datagram dial", hints)
		}
	})
}

// FuzzAdmitProof feeds the bytes a client sends inside the TLS stream
// after its handshake (the secret's proof) to Listener.Admit, over
// net.Pipe with a real handshake: the fuzz bytes are XORed onto the right
// proof (all zero: the right one). No panic, no hang; Admit admits exactly
// when the first ProofSize bytes are the right proof, and the client then
// reads the Admitted verdict.
func FuzzAdmitProof(f *testing.F) {
	l, _, err := Mint(relay)
	if err != nil {
		f.Fatal(err)
	}
	addr := l.Address()
	f.Add(make([]byte, capaddr.ProofSize))
	f.Add(append(make([]byte, capaddr.ProofSize), 1, 2, 3))
	f.Add(append([]byte{1}, make([]byte, capaddr.ProofSize-1)...))
	f.Add(make([]byte, capaddr.ProofSize-1))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) > 1024 { // one TLS record: the server reads it whole
			in = in[:1024]
		}
		c, s := net.Pipe()
		defer c.Close() //nolint:errcheck
		serr := make(chan error, 1)
		go func() {
			_, err := l.Admit(context.Background(), s)
			if err != nil {
				_ = s.Close()
			}
			serr <- err
		}()
		defer s.Close() //nolint:errcheck
		tc := tls.Client(c, &tls.Config{
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			InsecureSkipVerify: true, // #nosec G402 -- the pin replaces the CA
			VerifyConnection:   addr.VerifyConnection,
			ServerName:         "nf1",
		})
		if err := tc.Handshake(); err != nil {
			t.Fatalf("handshake: %v (server %v)", err, <-serr)
		}
		exp, err := capaddr.Exporter(tc.ConnectionState())
		if err != nil {
			t.Fatal(err)
		}
		right := capaddr.Proof(addr.Secret, exp)
		sent := append([]byte(nil), in...)
		zero := len(in) >= capaddr.ProofSize
		for i := range min(len(in), capaddr.ProofSize) {
			zero = zero && in[i] == 0
			sent[i] ^= right[i]
		}
		if len(sent) > 0 {
			if _, err := tc.Write(sent); err != nil {
				t.Fatalf("write: %v", err)
			}
		}
		var v [1]byte
		if len(sent) < capaddr.ProofSize {
			_ = c.Close()
		} else if _, err := io.ReadFull(tc, v[:]); (err == nil && v[0] == Admitted) != zero {
			t.Fatalf("proof %x: verdict %x, %v; want admitted %v", sent, v, err, zero)
		}
		if err := <-serr; (err == nil) != zero {
			t.Fatalf("proof %x: Admit = %v; want admitted %v", sent, err, zero)
		}
	})
}
