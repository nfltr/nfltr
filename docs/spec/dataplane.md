# Data plane wire format (link v2, `nfdp/2`)

The binary framing that carries TCP tunnel sessions between an agent (or a
`nfltr forward` client) and the relay on a connection of their own, without
gRPC or HTTP/2. It is a `github.com/nfltr/link` connection of wire version 2
(the format is specified in link's `doc.go`, and held to
`testdata/v2_session.golden`); `relay/proto/wire/dataplane` is its
`pb.TCPData` adapter. The code is authoritative where they differ, and a
change to either changes both.

Version 1 (`nfdp/1`, the hello of a bare token, opens and closes as
`pb.TCPData` messages) was removed with link v0.5.0 and nfltr-relay v0.14.0,
in the nfltr v2.0.0 hard cut, which followed the agent leg, the client leg
and the link module (wire version 2).

## Legs and binding

**Agent leg.** The agent's authenticated `ConnectTCP` stream is offered a
data connection in its response metadata (`x-nfltr-tcp-data: 2`) together
with a bind token (`x-nfltr-tcp-bind`, 32 hex characters). The agent opens a
new TLS connection to the relay's one **port** and sends a link hello
(auth method token, the bind token as payload, its window, max sessions and
liveness); the relay tells it apart from an HTTP/2 connection by the first
four bytes (`NFDP` vs `PRI `). The bind token is the data connection's only
credential, issued only on a stream the relay took (its Hello and client
generation checked), so the data connection carries no generation of its
own.

```
hello  agent -> relay: "NFDP" 2 max_version features window max_sessions interval_ms timeout_ms auth_method auth_len auth
reply  relay -> agent: status(1): 0 bound (version, features, window, max sessions); 1 refused; 2 version (max version)
```

A refusal (unknown token, or a stream that binds no more connections)
carries no reason; the agent keeps using gRPC auxiliary streams. A version-1
hello (an agent before nfltr v2.0.0) gets the version reply, which such an
agent reads as a refusal. An agent of v2.0.0 or later uses a data
connection only when the relay offers `2`: against a relay that offers only
`1` (nfltr-relay before v0.9.0) its tunnels stay on gRPC streams, and it
logs one line saying to update the relay.

**Client leg.** `nfltr forward`/`pipe` opens a TLS connection to the relay's **HTTP
port** and upgrades it; a link hello (version 2, auth method none: the TLS
connection carried the machine certificate) follows the 101:

```
GET /connect/ HTTP/1.1
Connection: Upgrade
Upgrade: nfdp/2
X-Nfltr-Generation: 2

-> HTTP/1.1 101 Upgrade: nfdp/2, then the link hello and reply
```

Any other status is a refusal (`NoUpgradeError`): the relay predates the
upgrade, a proxy refused it, or the key or the client generation was
refused; the client then uses HTTP/2 tunnels. An `Upgrade: nfdp/1` (a
a client before v2.0.0) gets 426.

## Frames (both legs, both directions)

Link version 2 frames: `length(4) type(1) body`, types data (0), message
(1), window (2), open (3), close (4), ping (5), pong (6), goaway (7). The
adapter maps `pb.TCPData`:

- only a session id and data: a data frame, raw;
- an open (`open` set, no data): an OPEN frame whose header is the TCPData
  protobuf-encoded without its session id and open flag;
- only a session id and `close`: a CLOSE frame;
- anything else (fingerprint, `__e2ee__` target, control frames whose session
  id starts with `_`): a message frame, protobuf-encoded.

## Credit

Each side announces its window, in the hello and reply: how many bytes of
**one session** it buffers. A sender may have at most the peer's window of a
session's data unacknowledged; the receiver returns credit with window frames
once bytes leave its buffer. A slow reader stalls only its own session
(`link/chain_test.go` `TestChainStalledFarReader`; every `peerlink` Link
passes `link/peerlink/peerlinktest/peerlinktest.go` `Run`). An
OPEN starts a session's credit on both sides; a CLOSE ends it.

Bytes of one session arrive in order and intact; there is no order between
sessions (link `WIRE.md` "Data"; the wire is held byte for byte by
`link/vectors_test.go` `TestWireVectors` and a recorded session). A peer
silent for its liveness preset's interval plus timeout ends the connection
with `link/config.go` `ErrDeadPeer` on every session, on both ends (link
`README.md` "Liveness and deadlines"). `io.EOF` is only a deliberate
half-close; a reset, closed connection, dead peer or drain deadline reads
another error.

## Limits

| Limit | Value | Code |
|---|---|---|
| chunk a sender acquires credit for at once | 64 KiB | `link.MaxChunk` |
| window | 128 KiB .. 1 GiB | `link.MinWindow`, `link.MaxWindow` |
| data payload per frame | 1 MiB | link `maxData` |
| frame body | 1 + 255 + 1 MiB | link `maxFrame` |
| sessions per connection | the max sessions the peer announced | hello / reply; an open past it ends the connection, `link/mux.go` `ErrFull` |

## Deployment note

The agent leg is sniffed on the relay's one port. An L7 proxy or gRPC-aware load
balancer in front of the relay cannot pass it; the agent then falls back to
gRPC auxiliary streams, which works but is slower.
