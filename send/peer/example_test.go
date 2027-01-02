// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer_test

import (
	"context"
	"errors"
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

// call sends each 20 ms of sound as it comes and plays what arrives, until the
// session ends.
func call(ctx context.Context, s *peer.Session, mic <-chan []byte, play func([]byte)) error {
	go func() {
		for sound := range mic {
			err := s.SendDatagram(sound)
			if err != nil && !errors.Is(err, peer.ErrNoDatagrams) {
				return // the session ended, or the sound is over peer.MaxDatagram
			}
		}
	}()
	for {
		sound, err := s.ReceiveDatagram(ctx)
		if err != nil {
			return err
		}
		play(sound)
	}
}

// A call's sound goes in datagrams, and one that is lost is not waited for.
func ExampleSession_SendDatagram() {
	ctx := context.Background()
	s, err := peer.Join(ctx, "71299-the-other-side's-code", peer.Options{})
	if err != nil {
		return
	}
	mic := make(chan []byte) // the sound card's, 160 bytes each
	_ = call(ctx, s, mic, func([]byte) {})
}

// Two apps that paired with a code meet again without one.
func ExampleMeet() {
	ctx := context.Background()
	s, err := peer.Join(ctx, "71299-the-other-side's-code", peer.Options{})
	if err != nil || keep(ctx, s, "pairing") != nil {
		return
	}
	<-s.Done() // the app ended, say
	if s, err = again(ctx, "pairing"); err == nil {
		_ = s.Close()
	}
}

// onward is the next session, before the relay ends this one. Both sides are
// told at the same time, and both call it. A direct session has no such end, and
// this waits until it is over.
func onward(ctx context.Context, s *peer.Session, file string) (*peer.Session, error) {
	select {
	case <-s.Ending(): // 5 minutes are left
		return again(ctx, file)
	case <-s.Done():
		return nil, s.Err()
	}
}

// A session that the relay carries goes on in a new one before its hour is over.
func ExampleSession_Ending() {
	ctx := context.Background()
	s, err := peer.Join(ctx, "71299-the-other-side's-code", peer.Options{})
	if err != nil || keep(ctx, s, "pairing") != nil {
		return
	}
	if next, err := onward(ctx, s, "pairing"); err == nil {
		_ = s.Close()
		_ = next.Close()
	}
}
