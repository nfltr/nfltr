// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catproto

import (
	"bytes"
	"strings"
	"testing"
)

// TestExecRoundTrip: every stdout byte reaches the client before the exit,
// whatever the split of the session's bytes.
func TestExecRoundTrip(t *testing.T) {
	var wire bytes.Buffer
	w, err := NewExecWriter(&wire)
	if err != nil {
		t.Fatal(err)
	}
	payload := strings.Repeat("0123456789", 10_000) // several frames
	if _, err := w.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	if err := w.End(Exit{Status: 3, Reason: "exit"}); err != nil {
		t.Fatal(err)
	}
	for _, split := range []int{1, 7, 14, 15, 4096, wire.Len()} {
		var out bytes.Buffer
		d := &Decoder{Out: &out}
		b := wire.Bytes()
		for len(b) > 0 {
			k := min(split, len(b))
			if _, err := d.Write(b[:k]); err != nil {
				t.Fatalf("split %d: %v", split, err)
			}
			b = b[k:]
		}
		if out.String() != payload {
			t.Fatalf("split %d: got %d bytes, want %d", split, out.Len(), len(payload))
		}
		if x := d.Exit(); x == nil || x.Status != 3 || x.Reason != "exit" || !d.Exec() {
			t.Fatalf("split %d: exit %+v", split, x)
		}
	}
}

// TestExecDecoderPassesOtherServicesThrough: a session that is not an
// exec service's reaches stdout unchanged, also when its first bytes
// start like the hello, and a short session is flushed.
func TestExecDecoderPassesOtherServicesThrough(t *testing.T) {
	for _, in := range []string{"hello world", "\x00nfltr-x", "SSH-2.0-OpenSSH\r\n", "\x00"} {
		var out bytes.Buffer
		d := &Decoder{Out: &out}
		for i := range len(in) {
			if _, err := d.Write([]byte{in[i]}); err != nil {
				t.Fatal(err)
			}
		}
		if err := d.Flush(); err != nil {
			t.Fatal(err)
		}
		if out.String() != in || d.Exec() || d.Exit() != nil {
			t.Fatalf("%q: got %q exec=%v", in, out.String(), d.Exec())
		}
	}
}

func TestExecDecoderRefusesBadFrames(t *testing.T) {
	for _, in := range []string{ExecHello + "z\x00\x00\x00\x00", ExecHello + "d\xff\xff\xff\xff", ExecHello + "x\x00\x00\x00\x01{"} {
		d := &Decoder{Out: &bytes.Buffer{}}
		if _, err := d.Write([]byte(in)); err == nil {
			t.Fatalf("%q: no error", in)
		}
	}
}

// TestCloseEventCountsExecFraming pins what a pipe close event's
// bytes_in counts on an exec session (docs/guides/connect-sidecar.md): the
// session's bytes before decoding, so 22 echoed bytes in one frame are 79
// (hello 14, data frame 5+22, exit frame 5+33), while stdout gets 22.
func TestCloseEventCountsExecFraming(t *testing.T) {
	var wire bytes.Buffer
	w, err := NewExecWriter(&wire)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("hello nf1 dogfood ok!\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.End(Exit{Status: 0, Reason: "exit"}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	d := &Decoder{Out: &out}
	if _, err := d.Write(wire.Bytes()); err != nil {
		t.Fatal(err)
	}
	if wire.Len() != 79 || out.Len() != 22 {
		t.Fatalf("wire %d bytes (bytes_in), stdout %d; want 79 and 22", wire.Len(), out.Len())
	}
}

// Ping is an empty data frame the client decodes to nothing; none goes
// after the exit.
func TestExecPing(t *testing.T) {
	var wire bytes.Buffer
	w, err := NewExecWriter(&wire)
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Ping()
	_, _ = w.Write([]byte("out"))
	_ = w.Ping()
	_ = w.End(Exit{Status: 0, Reason: "exit"})
	_ = w.Ping()
	var out bytes.Buffer
	d := &Decoder{Out: &out}
	if _, err := d.Write(wire.Bytes()); err != nil || out.String() != "out" || d.Exit() == nil || d.Exit().Reason != "exit" {
		t.Fatalf("err %v out %q exit %+v", err, out.String(), d.Exit())
	}
}
