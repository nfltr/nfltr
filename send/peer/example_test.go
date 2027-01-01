// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer_test

import (
	"context"
	"net"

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
