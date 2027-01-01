# nfltr specification

How the nfltr client and the relay work together. The code is normative:
every rule here cites the file or package that implements it, and where the
two differ the code wins.

The relay's core (sessions, routing, shares, the wire) is `relaycore/`; the
SDK and the protocol are `relay/client/` and `relay/proto/`. The relay
server around the core (accounts, storage, the dashboard) is not in this
repository; where a rule here is kept by it, the text says "the relay
server" and names no file. The orch plugin has its own specification.

| File | Contents |
|---|---|
| [failure-model.md](failure-model.md) | Each relay and client failure, what happens, the invariant that protects it, and the test that proves it |
| [security.md](security.md) | Trust boundaries, credentials, your own relay (beta), what the relay sees |
| [wire-freeze.md](wire-freeze.md) | The share wire's version range: what the CLI and the app say when a side or the relay needs a newer build (relaycore/spec/WireVersion.tla) |
| [dataplane.md](dataplane.md) | The binary data plane (link v2, `nfdp/2`): hello and upgrade, frames, per-session credit, limits |

Reference documents rendered from the code ([docs/reference](../reference/README.md),
`make docs-generate`): [metrics](../reference/metrics.md), [wire](../reference/wire.md) and the
[architecture map](../reference/architecture.md). `TestSpecCitationsResolve`
(`cmd/tools/docs-ref`) fails when a code citation in this spec names a
file, line or symbol that no longer exists.

## Components

| Component | Owner | Role |
|---|---|---|
| Relay | `relaycore/core/session/`, `relaycore/core/directory/`, `relaycore/frontend/`; the relay server | gRPC `Dispatcher` service (`relay/proto/pb/service.proto`), REST API, auth, takeover, agent drain, presence |
| Your own relay (beta) | the relay server (`nfltr-relay serve --data-dir`, reached as `nfltr relay serve` through `cmd/nfltr/internal/plugin`), `relay/client/relaytrust` (client certificate pin), `cmd/nfltr/internal/cliconfig/relay.go` (`nfltr login --relay`) | The relay core with secure defaults; clients pin its certificate ([security.md](security.md#your-own-relay-beta)) |
| Relay mailboxes | `relay/proto/nfltr/mailbox/v1/`; the relay server | Generic per-owner mailboxes (seq cursor, ack, idempotency), webhooks into a mailbox, content-free Web Push |

## Glossary

| Term | Meaning (code anchor) |
|---|---|
| **instance id** | `x-agent-instance`, one UUID per process. It tells the relay whether a reconnect is the same process (keep) or a new one (take over). `nfltr up` sends one too, a value of its own (`relay/client/agent/connect.go`), so a process replaced while it was offline does not take the name back (`relay/client/rpcclient/a2a.go:264-267`, `relaycore/core/session/dispatcher_session_takeover.go`) |
| **relay pin** | `relay_cert_sha256` / `NFLTR_RELAY_CERT_SHA256`: the SHA-256 of your own relay's certificate, trusted in addition to the system roots (`relay/client/relaytrust`) |
