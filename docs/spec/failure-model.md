# Failure model

What each relay or client failure does, the invariant that bounds it, and
the automated check that proves it. The checks are listed so a regression
fails a named gate. The `make` targets here run the relay server too, which
is not in this repository: the maintainers run them before a release.

## Failures

### Relay restart (SIGTERM) or kill (SIGKILL)

Every client's stream drops. Clients redial with backoff (5 s → 30 s) under
the same instance id, so the relay treats each as a reconnect, not a
takeover. Relay registrations do not survive the restart; the clients'
redial restores them.

**Proof:** `make test-standalone-relay-restart`, and a run against
nfltr.xyz after each release.

### Restart of your own relay (`nfltr relay serve`, beta)

As a relay restart above, with the beta's single-process configuration
(file key store, in-memory broker and cache in the data directory):

- The key and the certificate fingerprint stay the same (both live in the
  data directory), so clients reconnect without a new `set-relay`.
- Mailboxes and webhooks (queued envelopes) are in memory there (no SQL
  store) and are lost; a webhook must be created again.
- There is one relay process: no HA.

**Proof:** `make smoke-test-private-relay` (manual restart row: agent
listed again within 12 s).

### Relay deploy window (down 30-90 s)

As above, but longer: a deploy drains the agents first.

**Proof:** `make test-standalone-relay-restart`.

### Unrecognised connection error in a long-lived client

A client that outlives its connection (`up`/`http`/`share` agents, `serve`) redials with
backoff on **every** error except a closed fatal list that redialing cannot
fix: the relay refusing the identity (gRPC `Unauthenticated`,
`PermissionDenied`), a client generation or protocol version refused
(`FailedPrecondition` carrying `agentwire.ClientGenerationTooOld` or
`RelayTooOld`), invalid configuration (`InvalidArgument`, or a
`cliutil.InvalidConfig` the loop's function returns), another process taking
the agent id (session replaced), and the process's own context cancelled,
which returns cleanly. Each fatal exit carries an actionable message
(`cliutil.FatalError`). Error text is never consulted: a silence error such as
`rpcclient: no frame from the relay for 1m0s: connection lost`, or any text
nobody anticipated, costs a redial, not the process. Found by a soak: a client
paused past its heartbeat window and resumed exited because the silence error
was not on a retryable-substring allow-list. Backoff stays the bounded,
jittered `relayoutage` schedule (fast window, then `--retry-wait` doubling to
the cap); a client whose relay is down for 75 s used 0.04 s of CPU (0.05 % of one
core), 59 dials.

One-shot commands keep exit-on-unrecognised-error (bounded attempts): the
connect dials (`pipe`, `cp`), whose input is consumed once.

**Protects:** liveness (a client that can reach the relay again does).

**Proof:** `cmd/nfltr/internal/cliutil/fatal_test.go`
(`TestRetryLoopRedialsOnAnUnknownError`,
`TestRetryLoopExitsOnEachFatalClassWithAnActionableMessage`,
`TestRetryLoopContextCancelExitsCleanly`,
`TestRetryLoopDoesNotSpinWhileTheRelayIsDown`).

### Network partition or WAN latency

Partitions behave as disconnects and are bounded by the same reconnect
windows. `make test-network-faults` fails on any wrong, duplicated,
reordered or missing application byte across them.

## Gates

| Gate | Cost | Runs |
|---|---|---|
| `make test-network-faults` | $0 (docker) | Connect sidecar under loss, latency, partitions and relay restarts |
| (run by us after each release) | $0 | nfltr.xyz: pipes by name and nf1 (direct, relayed), a share and a mailbox round trip, bytes exactly once |
| `make smoke-test-private-relay` | $0 (docker) | `nfltr relay serve` with agents joined by `set-relay`, the feature matrix, no egress out of an `--internal` network |
