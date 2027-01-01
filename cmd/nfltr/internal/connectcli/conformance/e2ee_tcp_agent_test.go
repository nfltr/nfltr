// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"hash"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestE2EETCPAgent: `nfltr serve --forward --e2ee`
// and `nfltr pipe <agent>/<service>` from an enrolled machine: the session is
// TLS of organisation mode the agent ends and the target's bytes arrive
// whole, sha256 compared (64 MiB from a target that speaks first). With
// relay client v0.21.8 or older the agent took every end-to-end encrypted
// session for an E2EE share's HTTP and the client got nothing.
// A plain session is refused (exit 4, ERROR_REASON_E2EE_REQUIRED) saying
// how to reach it (an enrolled machine, without --plain), never served:
// the relay could read it (before, nothing refused it).
func TestE2EETCPAgent(t *testing.T) {
	t.Parallel() // its own relay, agent and ports
	r := startRelay(t)
	payload := make([]byte, 64<<20)
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	cipher.NewCTR(block, make([]byte, 16)).XORKeyStream(payload, payload)
	want := sha256.Sum256(payload)
	gen := serve(t, func(c net.Conn) {
		_, _ = c.Write(payload)
		_ = c.(*net.TCPConn).CloseWrite()
		_, _ = io.Copy(io.Discard, c)
	})
	port := strconv.Itoa(gen.port())
	tcp := r.as(t, "big", "web").nfltr("serve", "big", "--forward", "localhost:"+port, "--agent", "big", "--e2ee", "--server", "127.0.0.1:"+strconv.Itoa(r.port))
	tcp.Env = append(tcp.Env, "NFLTR_PROXY_URL=https://"+r.httpAddr()) // its HTTPS address: the org name check asks it
	agent := startProc(t, "agent big", tcp)
	agent.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "big/") })

	_, plain := r.dialRun(t, "x", 4, "refused", "big/big")
	if errs := plain.events("error"); errs[0].Reason != "ERROR_REASON_E2EE_REQUIRED" || !strings.Contains(errs[0].Message, "nfltr join") {
		t.Fatalf("plain dial: %+v, want ERROR_REASON_E2EE_REQUIRED saying how to reach it", errs[0])
	}

	// stdout into a writer, read after the exit: dial exits at the stream's
	// end, and a StdoutPipe would be closed by startProc's Wait before the
	// last bytes were read ("file already closed", runner 381ad36ba).
	var h *countingHash
	_, code := finished(t, 30*time.Second, func() *proc {
		cmd := r.enrolled(t).dial("big/big")
		h = &countingHash{h: sha256.New()}
		cmd.Stdout = h
		return startProc(t, "dial", cmd)
	})
	if code != 0 {
		t.Fatalf("dial exit %d", code)
	}
	if h.n != int64(len(payload)) || [32]byte(h.h.Sum(nil)) != want {
		t.Fatalf("read %d bytes (want %d), sha256 match %v", h.n, len(payload), [32]byte(h.h.Sum(nil)) == want)
	}
}

// countingHash hashes and counts what is written to it.
type countingHash struct {
	h hash.Hash
	n int64
}

func (c *countingHash) Write(b []byte) (int, error) {
	c.n += int64(len(b))
	return c.h.Write(b)
}
