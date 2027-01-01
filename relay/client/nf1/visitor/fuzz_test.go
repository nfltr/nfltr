// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package visitor

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// FuzzReadSignal feeds the agent's answer on a page's control session to readSignal: no panic; it reads no more
// than the message's stated length, at most maxSignal, and a message it
// takes is written back as one that reads the same.
func FuzzReadSignal(f *testing.F) {
	msg := func(s string) []byte {
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(s))), s...) // #nosec G115 -- short
	}
	f.Add(msg(`{"type":"offer","sdp":"v=0\r\n"}`))
	f.Add(msg(`{"type":"rollback"}`))
	f.Add(msg(`{"type":7,"sdp":{}}`))
	f.Add(msg("null"))
	f.Add([]byte{0, 0, 'x'})
	f.Add([]byte{0xff, 0xff, '{'})
	f.Fuzz(func(t *testing.T, in []byte) {
		r := bytes.NewReader(in)
		sd, err := readSignal(r)
		if read := len(in) - r.Len(); read > 2+maxSignal || read > 2 && read > 2+int(binary.BigEndian.Uint16(in)) {
			t.Fatalf("read %d bytes of %x", read, in)
		}
		if err != nil {
			return
		}
		var w bytes.Buffer
		if err := writeSignal(&w, sd); err != nil {
			return // escaping can take it over the limit
		}
		again, err := readSignal(&w)
		if err != nil || (sd == nil) != (again == nil) || sd != nil && *again != *sd {
			t.Fatalf("%+v reads back as %+v, %v", sd, again, err)
		}
	})
}
