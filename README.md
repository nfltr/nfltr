# nfltr

Reach your software inside a customer's network with no VPN and no open port;
the customer approves, sees and ends every access.

## Example

Send a file from one computer to another, with no account. Install `nfltr` on
both (macOS or Linux):

```sh
curl -fsSL https://nfltr.xyz/install.sh | sh
```

On the first computer, `send` prints a code:

```console
$ nfltr send report.pdf
Sharing report.pdf (1 file, 17 bytes)
Code: 33501-smoke-century-chapter
```

On the other one, use that code and accept:

```console
$ nfltr receive 33501-smoke-century-chapter
The sender offers report.pdf (1 file, 17 bytes)
Received 1 files (17 bytes) into /home/you, each verified.
```

The file is end-to-end encrypted. It goes directly between the two computers
when their networks allow it, and through the relay when they do not.

Then reach a service in another network:

- [Your software in your customers' networks](web/docs/guides/your-software-in-customer-networks.md):
  an engineer asks, the customer approves, the access ends by itself.
- [Get started](web/docs/guides/00-getting-started.md) with your own machines.

The client uses the relay at nfltr.xyz unless you name
[your own](web/docs/guides/own-relay.md).

## Build a peer-to-peer app

The Go package `send/peer` connects two copies of your app on any two
machines, with no account and no server of yours. This is a whole chat:

```go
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

Run it on one machine, and give the code it prints to the other:

```sh
go mod init chat && go get github.com/nfltr/nfltr@main && go mod tidy
go run .              # prints a code, and waits
go run . <code>       # on the other machine: joins
```

| Call | What it does |
|---|---|
| `peer.Offer(ctx, opts)` | opens a session and returns the code to show |
| `peer.Join(ctx, code, opts)` | joins the session of that code |
| `s.Pairing(ctx)` | a secret that each side stores, to meet the other again with no code |
| `peer.Meet(ctx, pairing, opts)` | both sides call it later: a new session, with no code |
| `s.Open(ctx, name)` | opens a named stream to the other side, up to 1,024 at once |
| `s.Accept(ctx)` | waits for the other side's next stream |
| `st.Read`, `st.Write`, `st.CloseWrite` | a stream is a `net.Conn` that can also end its writing alone |
| `s.Direct()` | whether the bytes go directly now, or through the relay |
| `s.Ending()` | tells how long is left, 5 minutes before the relay ends a relayed session |
| `s.Remove()` | ends the session at once on both sides: the other one is removed |
| `s.Done()`, `s.Err()` | when the session ended, and why |
| `peer.Options{Relay, RelayOnly, Logger}` | a relay of your own; never show the other side this machine's address |

The session is end-to-end encrypted and survives a change of network.
A direct session lasts until you close it; on nfltr.xyz a relayed one lasts an
hour, and your app is told before it ends. Then the two
[meet again](web/docs/guides/peer-to-peer-app.md#again) with no code, if each
stored its pairing. [The guide](web/docs/guides/peer-to-peer-app.md)
has every error, the limits and an example with several kinds of stream.

## Build

You need the Go version that `go.mod` names. The dependencies are in `vendor/`.

```sh
make build     # bin/nfltr, bin/nfltr-send, bin/nfltr-pipe
make test      # downloads the released nfltr-relay once, for the tests
```

A Go program can use the client SDK, for example `relay/client/nfnet`:
`go get github.com/nfltr/nfltr@main`. The Go API may change at any
release.

## What is open and what is not

Open, in this repository, under Apache-2.0: the client `nfltr`, the small
programs `nfltr-send` and `nfltr-pipe`, the client SDK (`relay/client`), the
protocol (`relay/proto`), the core of the relay (`relaycore`) and the
specifications with their TLA+ and ProVerif models.

Closed: the relay server `nfltr-relay` around that core (you can run its
released binary yourself), the hosted service at nfltr.xyz with its dashboard,
and the Ferryit apps.

The [threat model](web/docs/guides/threat-model.md) says what we claim about a
relay that carries your data, and what we do not. There has been **no
independent security review yet**.

## How this repository is made

We work in a private repository. Each release generates this tree from it, as
one commit with the tag `release-` and the version; earlier history is not
published. The released `nfltr` is built from that commit, for every platform.
To compare:

```sh
nfltr version                             # has a line "public commit: ..."
git rev-parse 'release-2.1.160^{commit}'  # your version: the same commit
```

The release notes name the commit too. Releases before 2.1.160 have no such
line.

- Questions, bugs and ideas: open an issue here.
- Patches: open a pull request here. We apply an accepted patch in our source
  with you as its author, close the pull request, and the change arrives here
  with the next release. [CONTRIBUTING.md](CONTRIBUTING.md) has the details and
  the tests that are left out.
- Security: not in an issue; write to oss@nfltr.xyz ([SECURITY.md](SECURITY.md)).

## Layout

| Directory | Content |
|---|---|
| `cmd/nfltr` | the `nfltr` command |
| `send`, `pipe` | the two small programs and their engines |
| `relay` | the client SDK, the protocol, organisations and grants |
| `relaycore` | the relay's core |
| `internal` | what the commands share |
| `spec`, `*/spec` | the TLA+ and ProVerif models |
| `docs`, `web/docs` | specification, guides, reference |

## Licence

[Apache-2.0](LICENSE). Third-party licences are in [NOTICE](NOTICE). The code is
free to use; the names nfltr and Ferryit are not: see
[TRADEMARKS.md](TRADEMARKS.md).
