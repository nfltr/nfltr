<p align="center"><img src="docs/logo.svg" width="96" alt="relay-core"></p>

# relay-core

`github.com/nfltr/nfltr/relaycore` is the session core of the nfltr relay as a Go
module: agents behind NAT dial out to it over gRPC and register; clients that
hold the same key open byte sessions to those agents' ports and services
through it, or send them HTTP requests. It authenticates every connection
through a chain of identity providers (a key file by default, your own
`identity.Provider` otherwise), and runs one replica with an in-process
directory: no database, no Redis, no hosted services.

It is a library first (`compose.Serve`, the `core/...` packages, frontend
plugins) and includes a small command, `nfltr-relay-core`, that runs it on its
own. The nfltr relay server (`nfltr-relay`) is built on it through its
exported API only.

Licensed Apache-2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)). Security reports:
[SECURITY.md](../SECURITY.md). Contributions: [CONTRIBUTING.md](../CONTRIBUTING.md).

## Quickstart

Go (the version `go.mod` names), git and a POSIX shell. This clones the
repository, builds the relay and the quickstart program, starts the relay with
no configuration (loopback only; clients and agents on one port, 8080; a token
written to `nfltr-relay-core.token`, mode 0600), connects an agent in front of
a TCP echo server, and sends bytes from a client through the relay to it:

<!-- quickstart -->
```sh
git clone https://github.com/nfltr/nfltr nfltr && cd nfltr/relaycore
go build -o bin/ ./cmd/nfltr-relay-core ./examples/quickstart
bin/nfltr-relay-core serve 2>relay.log &
trap "kill $!" EXIT
bin/quickstart -token-file nfltr-relay-core.token -agents 127.0.0.1:8080 -clients 127.0.0.1:8080
```

It prints `echoed: hello through nfltr-relay-core`. `make readme-quickstart`
runs this block as written (on free ports) and `scripts/time-to-first-byte.sh
[source]` times it from `git clone` to the echoed bytes.

The agent and the client are the relay's client SDK,
`github.com/nfltr/nfltr/relay/client/agent` and the data connection of
`github.com/nfltr/nfltr/relay/proto/wire/dataplane`; see
[examples/quickstart](examples/quickstart/main.go).

### Beyond loopback

Off loopback the relay serves TLS only; it refuses to listen elsewhere in
plaintext and says what to set. Bring your own certificate and key file:

```sh
LISTEN_ADDRESS=0.0.0.0 TLS_ENABLED=true TLS_CERT_FILE=relay.crt TLS_KEY_FILE=relay.key \
RELAY_CORE_TOKEN_FILE=nfltr-relay-core.token TCP_ENABLED=true bin/nfltr-relay-core serve --from-env
```

The guard binary authenticates one token (`<machine id> <name> <token>`,
the last line of `RELAY_CORE_TOKEN_FILE`, or `RELAY_CORE_TOKEN`; a start on
loopback writes one, machine `quickstart`): its own identity provider, as
[examples/custom-auth](examples/custom-auth/main.go)'s. A composition
brings its providers (`compose.Serve` without one returns
`ErrNoProviders`); the key file (`keyfile`) is the machine store of a relay
without a database whose machines enrol with single-use codes and present
certificates of its machine CA (nfltr-relay serve --data-dir). An agent
connects as any service of its machine (a valid service name) and is
reached as its agent ref `<machine id>-<service>`. `serve --from-env` reads
every setting from the environment (`PROXY_PORT`, the one public
port, `INTERNAL_PORT`, `METRICS_PORT`, `LISTEN_ADDRESS`, `RELAY_CORE_TOKEN`,
`RELAY_CORE_TOKEN_FILE`, `TCP_ENABLED`, `TLS_*`, ...; `platform/config` lists them, a key's
environment variable is its name upper-cased with `.` and `-` as `_`).
`/ready` and `/health` are on the internal port, Prometheus metrics on the
metrics port, both bound to `INTERNAL_ADDRESS` (default `127.0.0.1`: plain
HTTP with no credential; set it, e.g. to `0.0.0.0`, where probes or scrapes
come from another host or a container's network); on SIGTERM it drains (no new clients, open sessions run to the
grace period's end).

## As a library

- [examples/minimal](examples/minimal/main.go): a relay core, an agent and a
  client in one process (`compose.Serve` on your own listeners).
- [examples/custom-auth](examples/custom-auth/main.go): your own
  `identity.Provider` in place of the key file.
- [examples/custom-frontend](examples/custom-frontend/main.go): your own
  `frontend.Frontend` attached to the core: a plain TCP port that carries
  each connection to one agent's service.
- `relaycoretest.New(t)` starts a relay core on loopback in a test, as
  `httptest.NewServer` starts an HTTP server.

`make examples` builds and runs each of them; `go doc` documents every
exported package and symbol.

## Dependencies

The standard library, `github.com/nfltr/link` (with its QUIC
`peerlink/quiclink`) and the relay's protocol and client modules
`github.com/nfltr/nfltr/relay/proto` and `github.com/nfltr/nfltr/relay/client`. Linked
today besides (`cmd/nfltr-relay-core/links_test.go` fails on any other):

- gRPC and protobuf (`google.golang.org/grpc`, `google.golang.org/protobuf`,
  `google.golang.org/genproto`, `github.com/grpc-ecosystem/...`);
- Prometheus (`github.com/prometheus/client_golang` and its dependencies);
- viper and pflag (`github.com/spf13/...` and their dependencies), the
  settings;
- fsnotify (the key file's reload; on macOS `relay/client/dirwatch` alone), golang-lru (`hashicorp/golang-lru/v2`);
- quic-go, as `github.com/nfltr/quic-go` (a fork), through quiclink;
- `github.com/flynn/noise` (the relay client's end-to-end encryption);
- `github.com/jackpal/gateway` and `github.com/jackpal/go-nat-pmp` (the
  relay client's NAT-PMP port mapping for its direct path);
- `github.com/gtank/ristretto255` and its `filippo.io/edwards25519`
  (BSD-3; the ristretto255 group of `core/anonshare`'s CPace, decision in
  the reasons are in `docs/spec`);
- `github.com/google/uuid` (BSD-3; the version 4 call, transaction and
  request ids of `core/session`, `frontend/http` and relay/client's
  `rpcclient`: Go 1.26 has no `uuid` package). It links
  `database/sql/driver`, interfaces only (its UUID's Valuer; on Go 1.27
  also `database/sql/internal`), which the boundary tests allow;
- `golang.org/x/...` (crypto, net, sync, sys, text).

No cgo. Every module it links is public.

## Limits

- No ACME and no automatic certificates: TLS is the operator's certificate
  and key (`tls.cert_file`, `tls.key_file`).
- No OIDC or other hosted identity: the key file, or an `identity.Provider`
  you write.
- One replica: the directory is in-process; there is no replica link
  between relays in `compose.Serve`.
- The QUIC agent link is optional and off: `compose.Serve` and
  `nfltr-relay-core` serve agents over TCP; a composition that sets
  `compose.AgentPort.QUIC` (and TLS) serves it beside.
- Configuration is process-wide (viper), so one process runs one
  configuration; `relaycoretest` relays in one process share it.

## Versioning

The core is released with nfltr, one version for the repository. The exported
API may change between releases.

## Development

From the root of the repository: `go test ./relaycore/...`, and `make spec`
for the models. See [CONTRIBUTING.md](../CONTRIBUTING.md).
