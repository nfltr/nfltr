// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer_test

import (
	"context"
	"net"
	"os"
	"time"

	"github.com/nfltr/nfltr/send/peer"
)

func chat(net.Conn)    {}
func receive(net.Conn) {}

// serve answers each stream the other side opens, by its name, until the
// session ends.
func serve(ctx context.Context, s *peer.Session) error {
	for {
		st, err := s.Accept(ctx)
		if err != nil {
			return err // io.EOF: the other side closed the session
		}
		switch st.Name() {
		case "chat":
			go chat(st)
		case "file":
			go receive(st)
		default: // of a newer version of the app
			_ = st.Close()
		}
	}
}

// An app with several kinds of streams tells them apart by their names.
func ExampleStream_Name() {
	ctx := context.Background()
	s, err := peer.Join(ctx, "71299-the-other-side's-code", peer.Options{})
	if err != nil {
		return
	}
	go func() { _ = serve(ctx, s) }()
	st, err := s.Open(ctx, "file")
	if err != nil {
		return
	}
	_ = st.Close()
}

// keep stores what this side needs to meet the other again. Both sides call it
// while they are connected.
func keep(ctx context.Context, s *peer.Session, file string) error {
	p, err := s.Pairing(ctx)
	if err != nil {
		return err
	}
	return os.WriteFile(file, p, 0o600) // a secret: nobody else may read it
}

// again meets the other side with it, and waits a minute for them to call it
// too.
func again(ctx context.Context, file string) (*peer.Session, error) {
	p, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	return peer.Meet(ctx, p, peer.Options{})
}

// Two apps that paired with a code meet again without one.
func ExampleMeet() {
	ctx := context.Background()
	s, err := peer.Join(ctx, "71299-the-other-side's-code", peer.Options{})
	if err != nil || keep(ctx, s, "pairing") != nil {
		return
	}
	<-s.Done() // its hour is over, say
	if s, err = again(ctx, "pairing"); err == nil {
		_ = s.Close()
	}
}
