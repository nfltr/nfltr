// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package dataplane

import (
	"bytes"
	"testing"
)

// FuzzReadLinkHello feeds the first bytes of a plaintext agent link to the
// relay's reader: no panic; a hello it takes is what WriteLinkHello
// writes for that token, and nothing after it is read.
func FuzzReadLinkHello(f *testing.F) {
	f.Add([]byte(AgentLinkMagic + "\x00\x03tok"))
	f.Add([]byte(AgentLinkMagic + "\x00\x00"))
	f.Add([]byte(AgentLinkMagic + "\xff\xffx"))
	f.Add([]byte(AgentLinkMagic))
	f.Add([]byte("PRI * HTTP/2.0"))
	f.Fuzz(func(t *testing.T, in []byte) {
		r := bytes.NewReader(in)
		token, err := ReadLinkHello(r)
		if err != nil {
			if token != "" {
				t.Fatalf("refusal %v with token %q", err, token)
			}
			return
		}
		var w bytes.Buffer
		if err := WriteLinkHello(helloRW{bytes.NewReader([]byte{linkHelloBound}), &w}, token); err != nil {
			t.Fatalf("token %q read, not written: %v", token, err)
		}
		if read := in[:len(in)-r.Len()]; !bytes.Equal(read, w.Bytes()) {
			t.Fatalf("read %x, writes back as %x", read, w.Bytes())
		}
	})
}

type helloRW struct {
	r *bytes.Reader
	w *bytes.Buffer
}

func (h helloRW) Read(p []byte) (int, error)  { return h.r.Read(p) }
func (h helloRW) Write(p []byte) (int, error) { return h.w.Write(p) }
