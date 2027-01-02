// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"testing"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/session/sessiontest/fake"
)

// chainPair is one link session with FeatureChain: its opener's end and
// its accepter's, over an in-memory connection (net.Pipe: it works in a
// synctest bubble too).
func chainPair(t *testing.T) (opener, accepter *link.Session) {
	t.Helper()
	cc, sc := net.Pipe()
	accepted := make(chan *link.Session, 1)
	go func() {
		c, _, err := link.Server(context.Background(), sc, link.Config{Auth: link.NoAuth})
		if err != nil {
			close(accepted)
			return
		}
		m := link.NewMux(c)
		t.Cleanup(func() { _ = m.Close() })
		go func() { _ = m.Serve(func(_ []byte, s *link.Session) { accepted <- s }) }()
	}()
	c, err := link.Client(context.Background(), cc, link.Config{Auth: link.NoAuth})
	if err != nil {
		t.Fatal(err)
	}
	m := link.NewMux(c)
	t.Cleanup(func() { _ = m.Close() })
	go func() { _ = m.Serve(nil) }()
	if opener, err = m.Open(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if accepter = <-accepted; accepter == nil {
		t.Fatal("no session accepted")
	}
	t.Cleanup(func() { _, _ = opener.Close(), accepter.Close() })
	return opener, accepter
}

// The in-band edge (session_chain.go): a hop from an opener that answers
// link's own way to a far end that answers in band (the frame streams)
// passes the answer on, accepted or refused, and the bytes follow it
// unchanged.
func TestChainInbandEdges(t *testing.T) {
	t.Parallel()
	for _, refuse := range []bool{false, true} {
		o, hopIn := chainPair(t)
		out, farConn := fake.PlainSessionPair(t)
		go Forward(slog.New(slog.DiscardHandler), chainReplica, hopIn, func(context.Context) (peerlink.Session, func(), error) {
			return answering(out, true), nil, nil
		})
		if refuse {
			_ = dataplane.WriteAnswer(farConn, relayv1.ErrorReason_ERROR_REASON_TARGET_REFUSED, "connection refused")
			_ = farConn.Close()
		} else {
			_, _ = farConn.Write(dataplane.AppendAnswer(nil, 0, ""))
			_, _ = farConn.Write([]byte("hi"))
			_ = farConn.CloseWrite()
		}
		ctx, cancel := stalltest.WithTimeout(t.Context(), 10*time.Second)
		err := o.Answered(ctx)
		cancel()
		var ab *link.Abort
		switch {
		case refuse && (!errors.As(err, &ab) || answerReason(ab) != relayv1.ErrorReason_ERROR_REASON_TARGET_REFUSED || ab.Hops != 1):
			t.Fatalf("native refusal %v: want TARGET_REFUSED one hop beyond", err)
		case !refuse && err != nil:
			t.Fatalf("native accept %v", err)
		}
		if !refuse {
			if got, err := io.ReadAll(o); err != nil || string(got) != "hi" {
				t.Fatalf("after the native answer %q, %v: want the far end's bytes only", got, err)
			}
		}
	}
}

// TestChainRefusesPeerWithoutChain: an incoming session whose peer did not
// negotiate link.FeatureChain is reset, with no answer and no route.
func TestChainRefusesPeerWithoutChain(t *testing.T) {
	t.Parallel()
	in, client := fake.PlainSessionPair(t)
	routed := make(chan struct{}, 1)
	Forward(slog.New(slog.DiscardHandler), ChainConnect, in, func(context.Context) (peerlink.Session, func(), error) {
		routed <- struct{}{}
		return nil, nil, errors.New("routed")
	})
	_ = stalltest.SetReadDeadline(client, 10*time.Second)
	if n, err := client.Read(make([]byte, 64)); n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read %d, %v: want the session's end, no answer", n, err)
	}
	select {
	case <-routed:
		t.Fatal("a session without FeatureChain was routed")
	default:
	}
}
