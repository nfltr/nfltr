# Moving a gRPC application onto nfltr

A gRPC application keeps everything it has: protobuf, generated stubs,
streaming, deadlines, metadata, interceptors, its own TLS. Only the pipe
target changes, to a local endpoint of the connect sidecar
(`docs/guides/connect-sidecar.md`). The sidecar carries bytes (L4); it
never parses HTTP/2, so whatever gRPC does end to end keeps working:
`make test-connect-conformance` checks unary, server, client and bidi
streaming, deadlines and cancellation reaching the server, metadata and
trailers, 6 MiB messages, 128 concurrent streams, keepalive pings on a
channel left idle, UNAVAILABLE at once for an unreachable service, the
application's own TLS with an authority override, and the channel
reconnecting after the remote agent restarts.

The former grpc command is gone: a gRPC service is a published tcp service, and a
client reaches it through a `connect:` mapping (or `nfltr pipe`).

## Before

```
client ──TLS──▶ public ingress / VPN ──▶ ledger:50051
```

```go
conn, _ := grpc.NewClient("ledger.internal:443",
    grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)))
client := ledgerpb.NewLedgerClient(conn)
```

The service needs an ingress (load balancer, certificate, firewall rule)
or every client needs the VPN.

## After

On the service's machine, publish it (no inbound port; the agent connects
out):

```yaml
# ledger-host.yaml
agent: ledger
services:
  grpc: { tcp: 50051 }
```

```
nfltr up -c ledger-host.yaml
```

On each client machine, map it to a local endpoint:

```yaml
# app.yaml
connect:
  ledger: { target: ledger/grpc, listen: "unix:/run/user/1000/nfltr/ledger.sock" }
  # or listen: "127.0.0.1:50051", or on Windows listen: "pipe:nfltr-ledger"
```

```
nfltr up -c app.yaml
```

and change the target:

```go
conn, _ := grpc.NewClient("unix:///run/user/1000/nfltr/ledger.sock",   // or "localhost:50051"
    grpc.WithTransportCredentials(insecure.NewCredentials()))
client := ledgerpb.NewLedgerClient(conn) // unchanged
```

Python (grpcio): `grpc.insecure_channel("unix:///run/user/1000/nfltr/ledger.sock")`
(`connect/python/grpc_unix_client.py` in nfltr's examples). .NET (grpc-dotnet): a
`SocketsHttpHandler` whose `ConnectCallback` opens the named pipe or unix
socket, or `http://localhost:50051`
(`connect/csharp/GrpcClient/Program.cs` there). Java/Node: any channel
builder that takes `localhost:<port>`, or its unix-socket support.

A whole fleet migrated this way (a .NET 8 control plane and edge agents,
commands to an agent by name and agent-initiated bidi sessions, E2EE pins,
rollout and limits, an end-to-end test against released binaries):
`dotnet-fleet/` in nfltr's examples (MIGRATION.md there; available on request, oss@nfltr.xyz).

Drop what the ingress was for: the public listener, its certificate and
firewall rule, the VPN profile on clients. The relay admits only your
account's key (or a share) to the service, and the agent dials only the
services its file declares.

## Credentials: what is acceptable, and what the relay sees

- **Local hop.** Plaintext gRPC (`insecure`) to the local endpoint is
  acceptable on loopback, a unix socket (0600, in a directory only you can
  write) or a named pipe (your SID only). Loopback TCP is open to every
  local user: use `unix:` or `pipe:` on shared hosts.
- **Relay hop.** A session without a pin is TLS to the relay and
  plaintext inside the relay: the relay can read the gRPC bytes; its `open`
  event and `/status` row say `"e2ee": false`.
- **End to end without touching the application**: mark the service
  `e2ee: true` on the agent and give the mapping the agent's `pin:`
  (`docs/guides/connect-sidecar.md`, "End-to-end encryption"). The client
  keeps plaintext gRPC to its local endpoint; the session is TLS between the
  mapping's process and the agent, verified by the pin. The conformance
  suite runs every call shape that way (`TestGRPC`, "tcp e2ee", "pipe e2ee").
- **Or keep the server's own TLS** (the relay must not read it, the
  application owns the certificate): the
  client uses TLS credentials and the server's name as the authority, over
  the same local endpoint. It passes through unchanged:

  ```go
  conn, _ := grpc.NewClient("localhost:50051",
      grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool})),
      grpc.WithAuthority("ledger.internal"))
  ```

## Load balancing

One gRPC channel holds one HTTP/2 connection, which is one sidecar session
to one service of one agent. Consequences:

- Every RPC of that channel goes to the one agent its session reached;
  the sidecar never spreads one connection's RPCs.
- Per-connection balancing: a mapping to `<group>/<service>` (a service
  several machines publish under an organisation group) is one pick per
  connection, so each new channel (and each reconnect) lands on an online
  instance, healthy first. A long-lived channel stays on its instance:
  set the server's `MaxConnectionAge` so clients re-pick (standard L4
  practice). `/status` names the instances a mapping's sessions used;
  `nfltr services <group>/<service>` lists them
  (`docs/guides/connect-sidecar.md`, "Services by name").
- Client-side load balancing (`round_robin` over several resolved
  addresses) has nothing to balance over: the mapping is one address. Two
  mappings to two agents give two addresses a client resolver can list;
  per-RPC balancing over instances of one name is not offered.
- Server-side balancing behind the agent (the agent's target is a local
  load balancer) works as before, and shows as one instance.

## Reconnects and failures

- Remote agent offline: the sidecar closes each new connection at once, so
  calls fail fast with UNAVAILABLE (no hang) and gRPC's own backoff
  reconnects; `WaitForReady(true)` calls wait for it.
- Agent restart or relay loss mid-call: the connection ends, in-flight
  calls fail with UNAVAILABLE, the channel reconnects by itself.

## Keepalives, deadlines and retries

The sidecar checks these for you: for an application on plaintext HTTP/2
(h2c, as above) a mapping's `/status` row has `hints` (client keepalive,
calls without deadlines, a connection per call, streams not read) and
`grpc` counts (calls, those without `grpc-timeout`, `grpc-status` by
code); `docs/guides/connect-sidecar.md`, "Hints".

The pings are gRPC's own HTTP/2 frames: the sidecar carries them like any
other byte, so the server's keepalive enforcement still applies end to
end. What to set over a mapping (measured by `make test-grpc-liveness`;
the hops, numbers and the `forward:` exception are in
`docs/guides/connect-sidecar.md`, "Keepalives and deadlines"):

- **Client keepalive: off.** The relay hops are link's: a dead path
  ended an idle stream with UNAVAILABLE after 14.9 s with no keepalive
  set. Aggressive keepalive hurts: 10 s with `PermitWithoutStream`
  against a grpc-go server's default enforcement got a
  `too_many_pings` GOAWAY after 31 s, through the sidecar as without it.
- **Relaxed client keepalive only for a `forward:` target on another
  host with streams idle for minutes,** and only as fast as the server
  allows: `Time` at or above its `EnforcementPolicy.MinTime` (grpc-go's
  default 5 min), `Timeout` 20 s, `PermitWithoutStream` false. The
  agent's own TCP keepalive finds a silent host after 25.6 s (idle 10 s,
  3 probes 5 s apart; Go's default took 153 s), so the client keepalive
  is for a frozen host (its kernel still answers): 60 s / 20 s found one
  after 80 s (TCP alone: never), but against a default grpc-go server 60 s
  drew `too_many_pings` after 181 s.
- **Deadlines on every call.** `grpc-timeout` passes through unchanged
  (the handler saw 2,999 ms of 3,000 ms), and a deadline is the only thing
  that ends a call whose handler is stuck: keepalive pings are answered by
  the transport, so such a call stayed open past 45 s with keepalive on;
  a 2 s deadline ended it at 2.0 s.
- **Keep the UNAVAILABLE retry for idempotent calls.** A relay restart
  ends open calls with UNAVAILABLE at its drain deadline (10.1 s after
  SIGTERM, reason `drain_deadline` in the sidecar's `/status`); a
  retried call succeeded 11.6 s after SIGTERM (15.7 s in another run), once the relay was back.
  Right after a relay-to-agent path came back, the first opens can fail
  UNAVAILABLE for a few seconds too.
- **Server enforcement and `MaxConnectionAge`: unchanged.**
- **Short connect timeouts.** The local connect always succeeds; a call
  to a mapping whose agent is offline fails UNAVAILABLE in under 1 ms,
  and the sidecar's `--open-timeout` (10 s) bounds an open the relay does
  not answer.

```go
conn, _ := grpc.NewClient("unix:///run/user/1000/nfltr/ledger.sock",
    grpc.WithTransportCredentials(insecure.NewCredentials()))
// no grpc.WithKeepaliveParams: link watches the relay hops
ctx, cancel := context.WithTimeout(ctx, 2*time.Second) // every call
defer cancel()
resp, err := client.Get(ctx, req)
if status.Code(err) == codes.Unavailable { /* retry if Get is idempotent */ }
```

The hints see the traffic; [linkvet](https://github.com/nfltr/link/tree/main/linkvet)'s
gRPC checks see the code (`go vet -vettool=$(command -v linkvet) ./...`
after `go install github.com/nfltr/link/linkvet/cmd/linkvet@latest`):
`Recv` in a `select` with a `default:`, client streams neither received
to io.EOF nor canceled, a missing `CloseSend`, calls on
`context.Background()`, and a `grpc.Dial`/`NewClient` per request (in an
HTTP handler, a gRPC service method or a link accept handler). Each
report names the fix; over nfltr itself they found a sample that
receives in a `select` with a `default:` and never calls `CloseSend`
(samples in nfltr's examples). For Go code that uses link sessions
directly, link's debug mode (`-tags linkdebug`) reports at run time what
a vet check cannot see: sessions collected unclosed, two Reads or Writes
on one session at once, and idle sessions.
