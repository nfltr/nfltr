// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relay/client/agent"
)

// The ConfirmedEnd trace (RELAYTRACE=<dir>): the client's upload of one
// organisation session through a relay stand-in, as the test saw it, one
// NDJSON line each, to <dir>/confirmedend-<pid>-<n>.ndjson (one file per
// session), checked by relay spec/TraceConfirmedEnd.tla (spec/README.md
// "ConfirmedEnd.tla", Trace check). The model's S is the client's
// program, its R the stand-in agent's. Lines are written at the test's
// seams, under one lock: the client's before its call (Write, Close) and
// after Close returned (Closed), the agent's after its Read returned
// (Read, EOF, Err), the relay stand-in's before its step (Drop once it
// took the bytes, Forge, AckEnd, Cut). No product code is traced. A nil
// *ceTrace (no RELAYTRACE) records nothing.
//
// The honest run records the agent's direction of the same session too,
// to a file of its own (back) with the two programs' parts exchanged: the
// model's S is then the stand-in agent's program (its hello, its half
// close, what its Close at the session's end told it), its R the
// client's (its reads of the hello and its end).
var ceTraces atomic.Uint64

type ceTrace struct {
	mu   sync.Mutex
	f    *os.File
	back *ceTrace // the agent's direction, where the test records it
}

// agentDir is the trace of the agent's direction: nil when not recorded.
func (tr *ceTrace) agentDir() *ceTrace {
	if tr == nil {
		return nil
	}
	return tr.back
}

// newCETrace is a session's trace, nil without RELAYTRACE.
func newCETrace(t *testing.T) *ceTrace {
	t.Helper()
	dir := os.Getenv("RELAYTRACE")
	if dir == "" {
		return nil
	}
	name := fmt.Sprintf("confirmedend-%d-%d.ndjson", os.Getpid(), ceTraces.Add(1))
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- the tester's RELAYTRACE
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return &ceTrace{f: f}
}

func (tr *ceTrace) ev(ev string, kv ...any) {
	if tr == nil {
		return
	}
	m := map[string]any{"ev": ev}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if _, err := tr.f.Write(append(b, '\n')); err != nil {
		panic(err)
	}
}

// The client's program: a Write about to be made, total the upload's
// bytes with it; its Close about to be called; what its Close (or a
// Write before it) told it.
func (tr *ceTrace) write(total int) { tr.ev("Write", "n", total) }
func (tr *ceTrace) closing()        { tr.ev("Close") }
func (tr *ceTrace) closed(err error) {
	if err != nil {
		tr.ev("Closed", "res", "error")
		return
	}
	tr.ev("Closed", "res", "clean")
}

// The relay stand-in: n bytes of the client's taken and passed to nobody;
// bytes of its own written to the client inside the stream; its own
// acknowledgement of the client's end (the hop's ENDACK); the stream
// ended at x ("S": toward the client, "R": toward the agent).
func (tr *ceTrace) drop(n int)   { tr.ev("Drop", "n", n) }
func (tr *ceTrace) forge()       { tr.ev("Forge") }
func (tr *ceTrace) ackEnd()      { tr.ev("AckEnd") }
func (tr *ceTrace) cut(x string) { tr.ev("Cut", "x", x) }
func (tr *ceTrace) reader(r io.Reader) io.Reader {
	if tr == nil {
		return r
	}
	return &ceReader{tr: tr, r: r}
}

// ceReader is the agent's program reading the client's stream: each
// Read's bytes (the total so far), then its clean end or its error.
type ceReader struct {
	tr    *ceTrace
	r     io.Reader
	total int
}

func (c *ceReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.total += n
		c.tr.ev("Read", "n", c.total)
	}
	switch {
	case err == io.EOF:
		c.tr.ev("EOF")
	case err != nil:
		c.tr.ev("Err")
	}
	return n, err
}

// honestRelay is endAckingRelay's stand-in with no lie in it: every byte
// carried both ways, nothing said of its own, the hop ended once the
// agent's program was done with the session.
func honestRelay(t *testing.T, tr *ceTrace, srv *tls.Config, hello []byte) (Config, <-chan droppedUpload) {
	t.Helper()
	return relayStandIn(t, tr, srv, hello, nil, false)
}

// TestRelayCarriesAnOrganisationSessionsEnd is the honest run beside the
// TestRelayCannot tests: an upload in three writes through a relay that
// carries every byte ends with a nil Close, and the agent's program read
// all of it and its clean end (relay spec/ConfirmedEnd.tla Completes; its
// trace is one spec/TraceConfirmedEnd.tla accepts, and so is the trace of
// the agent's own direction: its hello, read to its end by the client).
func TestRelayCarriesAnOrganisationSessionsEnd(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		org := newRelayOrg(t)
		tr := newCETrace(t)
		if tr != nil {
			tr.back = newCETrace(t)
		}
		cfg, out := honestRelay(t, tr, serverTLS(org.web, agent.MachineALPN("web", "echo")), []byte("hello"))
		cfg.Relay, cfg.Token, cfg.Org = "relay.example:443", "key", org.cli
		c, err := dial(t, dialer(t, cfg), web("echo"), DialOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(tr.agentDir().reader(c)); string(got) != "hello" || err != nil {
			t.Fatalf("the agent's stream: %q, %v; want hello and its clean end", got, err)
		}
		b := bytes.Repeat([]byte("a third of an upload. "), 1<<12)
		for i := 1; i <= 3; i++ {
			tr.write(i * len(b))
			if _, err := c.Write(b); err != nil {
				t.Fatalf("write %d: %v", i, err)
			}
		}
		tr.closing()
		cerr := c.Close()
		tr.closed(cerr)
		if cerr != nil {
			t.Fatalf("Close through an honest relay: %v; want nil", cerr)
		}
		r := <-out // Close returned nil: the agent's program read the end
		if r.read != int64(3*len(b)) || r.err != nil || r.dropped != 0 {
			t.Fatalf("the agent read %d of %d bytes, its stream ended with (%v), the relay dropped %d; want all, a clean end, none", r.read, 3*len(b), r.err, r.dropped)
		}
		<-c.Done()
	})
}
