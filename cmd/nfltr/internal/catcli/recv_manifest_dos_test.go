// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

// The receive path a serving machine runs (xfer.ReceiveFrom, under
// `nfltr serve --recv`) bounds what one offer may ask it to hold: entries
// (1,048,576), the files' bytes (1 TiB) and the manifest's bytes in memory
// (256 MiB) by default, refused before a stage is opened (send's
// docs/manifest.md, Limits; the limits' own tests are send's
// TestReceiverBoundsTheOffer). This test offers what one admitted sender
// could: a 120k-entry manifest in one frame whose files total about 1.8 TiB,
// and requires the refusal rather than a want.

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/nfltr/nfltr/send/xfer"
)

func TestRecvRefusesAnOfferOverItsLimits(t *testing.T) {
	// 120k file entries of 16 MiB each (about 1.8 TiB) fit one 16 MiB
	// manifest frame.
	const n = 120_000
	ents := make([]xfer.Entry, n)
	for i := range ents {
		ents[i] = xfer.Entry{
			Path:   strconv.Itoa(i),
			Size:   16 << 20,
			Mode:   0o644,
			BLAKE3: "0000000000000000000000000000000000000000000000000000000000000000",
		}
	}
	frame, err := json.Marshal(xfer.Manifest{Version: 6, Entries: ents})
	if err != nil {
		t.Fatal(err)
	}

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	type res struct {
		ans xfer.Answer
		err error
	}
	done := make(chan res, 1)
	go func() {
		ans, err := xfer.Receive(b, t.TempDir(), nil)
		done <- res{ans, err}
	}()

	// Offer the oversized manifest in one frame: type 'M', 4-byte BE length.
	var hdr [5]byte
	hdr[0] = 'M'
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(frame)))
	if _, err := a.Write(append(hdr[:], frame...)); err != nil {
		t.Fatalf("offer the manifest: %v", err)
	}

	// Read the receiver's first reply frame. A want ('W') means it accepted
	// the whole manifest; a refusal ('A', ok=false) means it rejected it.
	var rh [5]byte
	a.SetReadDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.ReadFull(a, rh[:]); err != nil {
		t.Fatalf("read the reply header: %v", err)
	}
	pl := make([]byte, binary.BigEndian.Uint32(rh[1:]))
	if _, err := io.ReadFull(a, pl); err != nil {
		t.Fatalf("read the reply payload: %v", err)
	}
	a.Close()
	b.Close()
	<-done

	if rh[0] != 'W' {
		var ans xfer.Answer
		_ = json.Unmarshal(pl, &ans)
		if rh[0] == 'A' && !ans.OK {
			return // defended: the receiver refused the oversized manifest.
		}
		t.Fatalf("unexpected first reply frame %q", rh[0])
	}
	t.Fatalf("receiver accepted a %d-entry offer of %d bytes (sent a want): want it refused over the default limit", n, n*16<<20)
}
