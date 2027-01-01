// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Command example is a chat between two people, on any two machines:
//
//	go run .              prints a code, and waits
//	go run . 71299-...    joins with it
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/nfltr/nfltr/send/peer"
)

func main() {
	relay := flag.String("relay", "", "a relay of your own (host or host:port)")
	relayOnly := flag.Bool("relay-only", false, "never show the other side this machine's address")
	flag.Parse()
	if err := chat(context.Background(), flag.Arg(0), peer.Options{Relay: *relay, RelayOnly: *relayOnly}); err != nil {
		log.Fatal(err)
	}
}

// chat runs until either person ends their input (Ctrl+D).
func chat(ctx context.Context, code string, o peer.Options) error {
	st, err := connect(ctx, code, o)
	if err != nil {
		return err
	}
	fmt.Println("connected; type to talk")
	go func() {
		_, _ = io.Copy(st, os.Stdin)
		_ = st.Session.Close()
	}()
	_, err = io.Copy(os.Stdout, st)
	return err
}

// connect is the one stream the two talk on: who joins opens it.
func connect(ctx context.Context, code string, o peer.Options) (*peer.Stream, error) {
	if code != "" {
		s, err := peer.Join(ctx, code, o)
		if err != nil {
			return nil, err
		}
		return s.Open(ctx, "chat")
	}
	code, s, err := peer.Offer(ctx, o)
	if err != nil {
		return nil, err
	}
	fmt.Println("give the other person this code:", code)
	return s.Accept(ctx)
}
