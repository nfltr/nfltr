---
title: Build a Peer-to-Peer App
head_title: Build a Peer-to-Peer App in Go | NFLTR
description: "Connect two users of your Go app with a code: no account, no server of yours. Many encrypted streams, on a direct path when one is found and through the relay otherwise."
section: Guides
lead: "Your Go app can connect two of its users on any two machines, behind any routers. One side gets a code, the other enters it, and both have an encrypted session. Nobody signs in, and you run no server."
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

## Meet again without a code {#again}

A code connects two apps once. To connect them again after a restart, or when the relay's hour is over, each side stores a pairing while they are connected, and later both call `Meet`:

```go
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
```

Both sides can call `Meet` in any order. The one that comes second is connected within about 15 seconds, and both get a new session, with an hour of its own at the relay. If nobody comes before `ctx` ends, the error is `ErrAbsent`. The package stores nothing itself.

- **A pairing is a secret.** Whoever copies the file can take this side's place and meet the other side. They cannot read earlier sessions with it.
- **To remove the other side, delete the file** and end a `Meet` that waits with it. Either side can do that alone. The other side then waits for nobody and gets `ErrAbsent`. End a session that is still open with `Session.Remove`: it is over at once on both sides, and the other app reads `ErrRemoved`.
- Each side has a pairing of its own, so keep one file for each app you paired with. Use each in one `Meet` at a time.

## How long a session lasts {#life}

A direct session lasts until you close it; on nfltr.xyz a relayed one lasts an hour, and your app is told before it ends. No traffic is needed to keep a session open, and a side that is silent for two minutes is given up.

`Session.Ending` tells your app 5 minutes before the relay ends a session, so that the two can [meet again](#again) first:

```go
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
```

Streams do not move to the new session: open them again there. Nothing comes from `Ending` while the session is direct.

A direct path can break after days. The session then goes on through the relay, with its streams, and the relay's hour counts from that moment. After the first hour this needs a pairing: one of the two sides must have called `Session.Pairing` while they were connected. Without one the session ends with `ErrPathLost`. If the relay has no place for it, both sides read `ErrFull` or `ErrBusy`.

## Sound and positions: datagrams {#datagrams}

On a stream, everything behind a lost packet waits until it was sent again. A call or a game would rather lose that one. `SendDatagram` sends up to 1,100 bytes that arrive at once or not at all, beside the session's streams:

```go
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
```

- **Use them for** what is worth nothing late: sound, video frames in pieces, positions in a game, a cursor.
- **Do not use them for** anything that must arrive: messages, files, a game's score. Those belong on a stream.
- **They go on a direct path only.** Through the relay there are none, so with `RelayOnly` there never are. `SendDatagram` then returns `ErrNoDatagrams` and `Datagrams` reports false. The path can change at any time. A path that breaks is noticed within about four seconds, and what is sent until then is lost. An app that must work on every network sends on a stream while there are none.
- **Some are lost, and they can come in another order.** None comes twice. When the path carried nothing for a moment, up to 64 that waited come late. Put a number or a time in each, and drop the old ones.
- A datagram holds at most 1,100 bytes. A larger one is refused with `ErrDatagramSize`, never split.
- Sending never waits. More than the path takes is dropped, the oldest first, and a stream that has bytes to send keeps about half the path. The newest 128 wait for `ReceiveDatagram`.

## What to handle {#errors}

Every error is a value of the package that you can test with `errors.Is`, and its text says what to do next.

- **`ErrCode`, `ErrGuess`:** a code is good for one attempt. After a wrong one, offer again and give out the new code.
- **`ErrOver`:** the relay's hour for a relayed session is over. Both sides get this error then, on every stream, 5 minutes after [`Ending`](#life) told them. [Meet again](#again), or offer a new code.
- **`ErrPathLost`:** a direct session lost its path after more than an hour, and there is [no pairing](#life) to go on by. Offer a new code.
- **`ErrRemoved`:** one of the two sides called `Session.Remove`. Delete the pairing.
- **`ErrBudget`:** the relay carried all the bytes it carries for this session or this network today. Try again tomorrow, or run your own relay.
- **`ErrPeerGone`:** the other program ended or a network was lost for [more than a minute](#outage). [Meet again](#again), or offer a new code.
- **`ErrAbsent`:** the other side did not call `Meet` in time, or removed the pairing. Ask its person to open the app.
- **`ErrFull`:** apps have used their part of the public relay. Run your own.
- **`ErrNoDatagrams`:** the session goes on, but not on a direct path now. Send on a stream, or leave it out.
- **`io.EOF` from `Accept`:** the other side closed the session.

A code cannot be chosen. All streams of a session share one connection, so a lost packet delays them all: [datagrams](#datagrams) do not wait for it.

## When the network goes away {#outage}

A session goes on after 40 seconds without a network, on a direct path and through the relay, whichever side lost it. Nothing written is lost, and the first bytes come within about 10 seconds of the network's return. If only the direct path breaks, the session goes on [through the relay](#life).

After more than a minute without a network the session can end, and the app is told within 2 minutes.

When the other program is killed, this side is told after about 20 seconds. When it calls `Session.Close` first, this side is told in under a second, so close the session when your program is interrupted (Ctrl+C) too.

After such an outage or a kill, every stream, `Open` and `Accept` give `ErrPeerGone`, and the session cannot be resumed. Both sides call [`peer.Meet`](#again) with the pairing they stored. Without one, the side that offered calls `peer.Offer` again and shows its new code, and the other side calls `peer.Join` with that one. Streams start anew, so an app that wants to go on where it stopped says on the new session how far it came, a file's received length for example.

## Direct or through the relay {#paths}

A session starts through the relay, so it works at once. When the two networks allow a direct path, the session moves to it by itself and the relay carries none of your data any more. `Session.Direct` says which one it is now. Where no direct path is found, the session stays on the relay, [for an hour](#life) on nfltr.xyz.

## Who sees what {#privacy}

| | Sees | Never sees |
|---|---|---|
| The other side | what you send; your public IP address and your addresses on local networks | your addresses, when either side sets `RelayOnly` |
| The relay | both public IP addresses, when you were connected, how many bytes it carried, that this is an app's session, and that two apps which meet again are the same two | the words of the code, and what you send |

Everything between the two sides is encrypted end to end. The code pairs them, and one wrong guess ends it.

## Limits of nfltr.xyz {#limits}

These hold for what goes through the relay. Bytes on a direct path are not counted.

| Limit | Value |
|---|---|
| A code nobody uses | 10 minutes |
| A relayed session, from its join | 1 hour |
| Relayed bytes of one session | 5 GB |
| Relayed bytes of one network a day | 10 GB |
| Offers from one network an hour | 30 |
| Offers and offered sessions of one network at once | 8 |
| Pairings of one network that wait for the other side at once | 8 |
| New pairings of one network that wait, after the first 8 | 1 an hour |
| Wrong codes from one network an hour | 30 |
| Sessions of all apps at once | a quarter of the relay's (100 of 400) |

Fair use: the package tells the relay that a session is an app's, nothing checks that, and we ask you to leave it so. It keeps apps from crowding out people who send files.

## Many users: run your own relay {#own-relay}

The limits above are settings of a relay, so on [your own relay](/docs/guides/own-relay) you choose them. Start it with sessions without an account turned on:

```bash
NF1_ANON_ENABLED=true NF1_PARKED_ENABLED=true ANON_SHARE_ENABLED=true nfltr relay serve ...
```

`NF1_PARKED_ENABLED` is for apps that [meet again](#again).

Give the relay a certificate that your users' machines already trust, and name the relay on both sides: `peer.Options{Relay: "relay.example.com"}`. These settings, in the environment of `nfltr relay serve`, lift the limits:

| Setting | What it sets |
|---|---|
| `NF1_ANON_APP_SESSIONS` | sessions of apps at once (at most `NF1_ANON_SHARE_SESSIONS`, all sessions without an account) |
| `NF1_ANON_APP_LIFE` | how long a relayed session lasts (`1h`, `24h`); `0` is no limit |
| `NF1_ANON_APP_DAY_BYTES` | bytes a day for all apps together; `0` is no limit |
| `NF1_ANON_SHARE_BYTES` | bytes of one session |
| `NF1_ANON_SHARE_DAY_BYTES` | bytes a day for one network |
| `NF1_ANON_SHARE_PER_HOUR` | offers an hour from one network |
| `NF1_ANON_SOURCE_MAX` | offers and offered sessions of one network at once |

For an address that stays, sign in once on the machine that serves it, on nfltr.xyz or on your own relay, and [give out its address](/docs/guides/address-for-a-friend).
