// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// TestCarrierDownSaysConnectionLost: a share that stops as "the sender is
// gone" while this side's carrier cannot be reopened (its last dial did
// not open: all a browser learns of a WebSocket that failed) is this
// side's lost connection; once a dial opens again it is the sender's
// leaving, and other errors are never reworded.
func TestCarrierDownSaysConnectionLost(t *testing.T) {
	t.Parallel()
	var w carrier
	var open bool
	d := func(context.Context, *anonshare.Client, anonshare.Kind, string) (io.ReadWriteCloser, bool, error) {
		if open {
			return nopRWC{}, false, nil
		}
		return nil, true, errors.New("WebSocket failed to open")
	}
	c := w.client(tctx(t), "relay.test", d)
	dial := func() { _, _, _ = c.Dial(tctx(t), c, anonshare.KindShare, "tok") }

	if err := w.lost(ErrSenderGone); err != ErrSenderGone {
		t.Fatalf("before any dial: %v", err)
	}
	dial()
	var lost ErrConnLost
	if err := w.lost(ErrSenderGone); !errors.As(err, &lost) || err.Error() != "the connection to the relay broke and could not be reopened" {
		t.Fatalf("carrier down: %v, want ErrConnLost", err)
	}
	if err := w.lost(anonshare.ErrCancelled); err != anonshare.ErrCancelled {
		t.Fatalf("carrier down, the sender cancelled: %v", err)
	}
	open = true
	dial()
	if err := w.lost(ErrSenderGone); err != ErrSenderGone {
		t.Fatalf("carrier back: %v", err)
	}
}

type nopRWC struct{}

func (nopRWC) Read([]byte) (int, error)    { return 0, io.EOF }
func (nopRWC) Write(b []byte) (int, error) { return len(b), nil }
func (nopRWC) Close() error                { return nil }

// TestCarrierDefaultKeepsTheLadder: with anonshare's default carrier (a
// native receiver's: carrierDial nil) the watch is Dialed, so Dial stays
// nil and the receiver races QUIC against the HTTPS stream (the
// receiver was held to TCP); a dial that broke still says connection lost.
func TestCarrierDefaultKeepsTheLadder(t *testing.T) {
	t.Parallel()
	var w carrier
	c := w.client(tctx(t), "relay.test", nil)
	if c.Dial != nil || c.Dialed == nil {
		t.Fatalf("default carrier: Dial set %v, Dialed set %v; want the ladder (no Dial) watched by Dialed", c.Dial != nil, c.Dialed != nil)
	}
	c.Dialed(true, errors.New("no route to the relay"))
	var lost ErrConnLost
	if err := w.lost(ErrSenderGone); !errors.As(err, &lost) {
		t.Fatalf("carrier down: %v, want ErrConnLost", err)
	}
	c.Dialed(false, nil)
	if err := w.lost(ErrSenderGone); err != ErrSenderGone {
		t.Fatalf("carrier back: %v", err)
	}
}

// TestPeerCutIsThePeerGone: an nf1 session the relay reset because its
// connection to the other end ended (the other device killed, or off the
// network) is that end's leaving on either side (ErrSenderGone,
// ErrReceiverGone), as the box's word would say 20 s later; a refusal, a
// draining relay or this side's own lost connection is not.
func TestPeerCutIsThePeerGone(t *testing.T) {
	t.Parallel()
	cut := &nfnet.Error{Code: nfnet.CodeReset, Err: &link.Abort{Code: link.CodeConnLost, Msg: "link: connection closed: the peer closed it (EOF)"}}
	for _, gone := range []error{ErrSenderGone, ErrReceiverGone} {
		if err := sessionErr(cut, gone); !errors.Is(err, gone) || err.Error() != gone.Error() || GoneWhy(err) == "" {
			t.Errorf("sessionErr(the relay's cut, %v) = %v, want the peer gone", gone, err)
		}
	}
	for _, err := range []error{
		&nfnet.Error{Code: nfnet.CodeReset, Err: &link.Abort{Code: link.CodeDraining}},
		&nfnet.Error{Code: nfnet.CodeReset, Err: &link.Abort{Refused: true, Code: link.CodeConnLost}},
		&nfnet.Error{Code: nfnet.CodeReset, Err: io.ErrUnexpectedEOF},
	} {
		if got := sessionErr(err, ErrSenderGone); errors.Is(got, ErrSenderGone) {
			t.Errorf("sessionErr(%v) = the sender gone, want another end", err)
		}
	}
}
