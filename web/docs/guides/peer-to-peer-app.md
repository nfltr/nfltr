---
title: Build a Peer-to-Peer App
head_title: Build a Peer-to-Peer App in Go | NFLTR
description: "Connect two users of your Go app with a code: no account, no server of yours. Many encrypted streams, on a direct path when one is found and through the relay otherwise."
section: Guides
lead: "Your Go app can connect two of its users on any two machines, behind any routers. One side gets a code, the other enters it, and both have an encrypted session. Nobody signs in, and you run no server."
robots: noindex, follow
og_type: article
theme_color: "#0d1117"
---

***

## Install {#install}

The package is `github.com/nfltr/nfltr/send/peer`. It has no release of its own yet, so name a commit:

```bash
go get github.com/nfltr/nfltr@COMMIT
```

The package brings gRPC and Protocol Buffers with it, because a program registers its
address at the relay over them. The example below is a binary of about 20 MB.

## A chat in one file {#example}

`peer.Offer` returns a code and a session. `peer.Join` takes the code and returns the other end of the same session. Either side opens streams and the other accepts them. Each stream is a `net.Conn` that can also end its writing alone (`CloseWrite`).

```go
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
```

Run it on two machines. The first prints a code, and the second is started with that code.

## Several kinds of streams {#names}

A stream has a name, which its opener gives and `Name` returns on both sides. An app that chats and sends files opens each with a name of its own, and the other side accepts them all in one place:

```go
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
```

The other side writes `s.Open(ctx, "file")` once for each file: streams may share a name. A name is at most 255 bytes of UTF-8 text with no control characters, and `Open` refuses any other with an error. It travels with the stream's opening, so it costs no round trip. The name comes from the other side's program: check it as you check what that sends, before you use it as a file name, say.

## What to handle {#errors}

Every error is a value of the package that you can test with `errors.Is`, and its text says what to do next.

- **`ErrCode`, `ErrGuess`:** a code is good for one attempt. After a wrong one, offer again and give out the new code.
- **`ErrOver`:** a session lasts an hour from its offer, direct or relayed. Both sides get this error then, on every stream. Pair again to go on.
- **`ErrPeerGone`:** the other program ended or a network was lost for [more than a minute](#outage). Pair again.
- **`ErrFull`:** apps have used their part of the public relay. Run your own.
- **`io.EOF` from `Accept`:** the other side closed the session.

A code cannot be chosen. All streams of a session share one connection, so a lost packet delays them all. There are no datagrams.

## When the network goes away {#outage}

A session goes on after 40 seconds without a network, on a direct path and through the relay, whichever side lost it. Nothing written is lost, and the first bytes come within about 10 seconds of the network's return. If only the direct path breaks, the session goes on through the relay.

After more than a minute without a network the session can end, and the app is told within 2 minutes.

When the other program is killed, this side is told after about 20 seconds. When it calls `Session.Close` first, this side is told in under a second, so close the session when your program is interrupted (Ctrl+C) too.

After such an outage or a kill, every stream, `Open` and `Accept` give `ErrPeerGone`, and the session cannot be resumed. To join again, the side that offered calls `peer.Offer` again and shows its new code, and the other side calls `peer.Join` with that one. Streams start anew, so an app that wants to go on where it stopped says on the new session how far it came, a file's received length for example.

## Direct or through the relay {#paths}

A session starts through the relay, so it works at once. When the two networks allow a direct path, the session moves to it by itself and the relay carries none of your data any more. `Session.Direct` says which one it is now. Where no direct path is found, the session stays on the relay for its hour.

## Who sees what {#privacy}

| | Sees | Never sees |
|---|---|---|
| The other side | what you send; your public IP address and your addresses on local networks | your addresses, when either side sets `RelayOnly` |
| The relay | both public IP addresses, when you were connected, how many bytes it carried, and that this is an app's session | the words of the code, and what you send |

Everything between the two sides is encrypted end to end. The code pairs them, and one wrong guess ends it.

## Limits of nfltr.xyz {#limits}

These hold for what goes through the relay. Bytes on a direct path are not counted.

| Limit | Value |
|---|---|
| A code nobody uses | 10 minutes |
| A session, from its offer | 1 hour |
| Relayed bytes of one session | 5 GB |
| Relayed bytes of one network a day | 10 GB |
| Offers from one network an hour | 30 |
| Offers and offered sessions of one network at once | 8 |
| Wrong codes from one network an hour | 30 |
| Sessions of all apps at once | a quarter of the relay's (100 of 400) |

Fair use: the package tells the relay that a session is an app's, nothing checks that, and we ask you to leave it so. It keeps apps from crowding out people who send files.

## Many users: run your own relay {#own-relay}

The limits above are settings of a relay, so on [your own relay](/docs/guides/own-relay) you choose them. Start it with sessions without an account turned on:

```bash
NF1_ANON_ENABLED=true ANON_SHARE_ENABLED=true nfltr relay serve ...
```

Give the relay a certificate that your users' machines already trust, and name the relay on both sides: `peer.Options{Relay: "relay.example.com"}`. These settings, in the environment of `nfltr relay serve`, lift the limits:

| Setting | What it sets |
|---|---|
| `NF1_ANON_APP_SESSIONS` | sessions of apps at once (at most `NF1_ANON_SHARE_SESSIONS`, all sessions without an account) |
| `NF1_ANON_APP_DAY_BYTES` | bytes a day for all apps together; `0` is no limit |
| `NF1_ANON_SHARE_BYTES` | bytes of one session |
| `NF1_ANON_SHARE_DAY_BYTES` | bytes a day for one network |
| `NF1_ANON_SHARE_PER_HOUR` | offers an hour from one network |
| `NF1_ANON_SOURCE_MAX` | offers and offered sessions of one network at once |

The hour of a session is not a setting. For an address that stays, sign in once on the machine that serves it, on nfltr.xyz or on your own relay, and [give out its address](/docs/guides/address-for-a-friend).
