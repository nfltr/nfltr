# Connect an application to remote services (connect sidecar)

An application in any language reaches services on other machines through
nfltr without an SDK: it talks to a local endpoint, or runs `nfltr pipe`
as a child process. nfltr carries the bytes through the relay; the
application keeps its own protocol (HTTP, gRPC, a database's wire format).
gRPC applications: `docs/guides/grpc-over-connect.md`.

Code: `cmd/nfltr/internal/connectcli/` (pipe, mappings, events,
status), `cmd/nfltr/internal/localendpoint/` (endpoints),
the relay SDK's `nfnet` package (sessions; nfltr's
`cmd/nfltr/internal/transportcli/tcp_connect.go` builds its `Config`),
`cmd/nfltr/internal/upcli/connect.go` (the `connect:` section).

## Declarative: `connect:` in the `nfltr up` file

```yaml
# app.yaml
connect:
  db:     { target: home/db,     listen: "127.0.0.1:5432" }
  ledger: { target: ledger/grpc, listen: "unix:/run/user/1000/nfltr/ledger.sock" }
  win:    { target: ledger/grpc, listen: "pipe:nfltr-ledger" }   # Windows
  ssh:    { target: box1 22,     listen: "127.0.0.1:2222" }      # agent + port form
  vault:  { target: home/vault,  listen: "127.0.0.1:8200" }      # end to end on an enrolled machine
  web:    { target: home/web,    listen: "127.0.0.1:8080", plain: true }  # plain on purpose
status: "127.0.0.1:7801"
# inspect: false                 # no HTTP/2 inspection for any mapping ("Hints" below)
```

```
nfltr up -c app.yaml                      # alone, or beside services: in the same file
nfltr up -c app.yaml --log-format json --exit-with-parent   # NFLTR_CONFIG names an enrolled machine
```

- `target` is `<where>/<service>`: a machine's service (`web-1/pg`) or a
  group's (`db/pg`, any machine that publishes it: "Services by name"
  below); a capability address `nf1…`
  (no account: the address's relay and pin, always end to end; a literal
  address in a file others can read is refused, so write `${DNS_ADDR}`);
  The client resolves
  `<where>` at each open from the relay's machine names and listing; the agent forms
  (`<agent>/<service>`, `<machine>.<agent>/<service>`, `<ref>/<service>`,
  `<service>@<group>`, `<agent> <port>`) are refused: the one form is
  `<where>/<service>`. The other keys are `nfltr forward`
  flags with `_` for `-`, parsed by forward's own parser; `server`,
  `api_key`, `key_name`, `tls`, `cert_sha256` are process-wide and refused per
  mapping. `listen` is required. On a machine enrolled in an organisation
  every session of a mapping is end-to-end encrypted in organisation mode;
  `plain: true` makes that mapping's sessions plain on purpose
  ("End-to-end encryption" below). `inspect: false`
  turns the mapping's HTTP/2 inspection off ("Hints" below); a top-level
  `inspect: false` does so for every mapping that sets none.
- Endpoints: `host:port` (a host-less `:PORT` is 127.0.0.1; any local user
  can connect to loopback TCP), `unix:<path>` (the directory must be yours
  and not group/other writable; the socket is 0600 from the moment it
  appears: bound in a private directory, then renamed into place; a stale
  socket is replaced, a live one refused), `pipe:<name>` (Windows
  `\\.\pipe\<name>`, a DACL granting only your SID,
  `FILE_FLAG_FIRST_PIPE_INSTANCE`: a pipe someone else already holds fails
  the start), `udp:host:port` (a datagram listener for a udp service:
  "Datagram services" below). `nfltr forward --listen` takes the same
  forms. Port 0 is a port the kernel picks: the `listening` event
  (`--log-format json`) and `/status` name the port bound.
- The endpoint stays up while the remote is offline. Each accepted
  connection opens one session. While the remote agent is offline the open
  is held until `--open-timeout`: the relay holds each open up to 500 ms and
  answers it as soon as the agent registers, and the sidecar asks again
  (an older relay, which answers at once, every 250 ms), so an agent that
  comes back within it gets the
  connection, and the bytes the application already wrote flow. A relay
  that cannot route the open for now (`ERROR_REASON_DIRECTORY_UNAVAILABLE`)
  is asked again the same way, and so is an open whose path to the agent
  failed before the agent answered (a hop's connection lost, no route, a
  draining hop: an agent whose relay link died under the open while it
  redials after a network change); such an open never opened, and nothing
  was written to it. A session that cannot open (still refused
  so at the timeout, or any other refusal, at once) closes the connection (TCP: reset) with an `error`
  event saying why, so the application's own retry runs. The relay does
  not tell an offline agent from one it does not know (a caller cannot
  probe for agents), so an unknown agent is held the same way.
- Startup is all or nothing: an endpoint that cannot be bound, a key the
  relay refuses, or a mapping whose mode the relay's E2EE policy refuses
  stops the process (exit 1). An offline remote, or a relay unreachable at
  startup, is not a startup failure: the mapping is `degraded` until a
  session opens.
- SIGINT/SIGTERM: stop accepting, let open sessions run for `--drain`
  (default 5s), then reset them. The same drain holds for the services
  the file publishes: each leaves the relay at once (a new session finds
  the agent offline; a mapping or `pipe` elsewhere holds it for its own
  `--open-timeout`) and keeps the sessions already open through it.
- `--open-timeout` (default 10s) bounds each open, including the time it
  is held for an offline agent.

### Status

`status:` (loopback TCP, `unix:` or `pipe:` only) serves:

- `GET /status`:

  ```json
  {"relay":"ready",
   "services":[{"name":"home","direction":"publish","state":"ready",
                "e2ee":{"vault":true,"cache":false},
                "shares":[{"service":"web","url":"https://k3vq...fa2e.nfltr.xyz/","state":"active"}]}],
   "mappings":[{"name":"db","direction":"connect","target":"home/db","listen":"127.0.0.1:5432",
                "state":"ready","e2ee":false,"sessions":1,"opened_total":12,"failed_total":1,
                "last_error":{"code":"not_found","reason":"ERROR_REASON_AGENT_OFFLINE","message":"...","time":"..."}},
               {"name":"vault","direction":"connect","target":"home/vault","listen":"127.0.0.1:8200",
                "state":"ready","e2ee":true,"sessions":0,"opened_total":3,"failed_total":0,
                "last_error":null,"inspect":"opaque","hints":[]},
               {"name":"ledger","direction":"connect","target":"ledger/grpc","listen":"unix:/run/user/1000/nfltr/ledger.sock",
                "state":"ready","e2ee":false,"sessions":1,"opened_total":1,"failed_total":0,"last_error":null,
                "inspect":"h2c",
                "grpc":{"calls":40,"calls_without_deadline":37,"status":{"OK":38,"UNAVAILABLE":2}},
                "hints":[{"kind":"no_deadline","message":"set a deadline on every call: ...",
                          "evidence":{"calls":40,"calls_without_deadline":37},"share":0.925,
                          "top_paths":[{"path":"/ledger.v1.Ledger/Get","calls":30}],
                          "first_seen":"...","last_seen":"..."}]}]}
  ```

  `state`: `degraded` (no session opened yet, or the last one failed),
  `ready`, `failed` (the endpoint itself died). `relay`: `ready` once the
  relay accepted a published service (a service row `ready`; it stays so
  while the agent reconnects) or answered an open, `unreachable` when the
  last open did not reach it (and no service is ready), `unknown` before
  any. A mapping's `e2ee` is true in organisation mode: every session it
  opened is TLS with the organisation's machine its target names.
  A service row (an agent with `agent:`) maps each tcp service to its mode
  as the relay accepted it.
  A `<group>/<service>` mapping's `instances` are the machines its recent
  sessions used (`[{"machine":"web-1","sessions":7,"last_open":"..."}]`,
  the most recent first, at most 16): the machine name of each session's
  certificate, the relay's pick per session.
  `last_error.reason` is what the code does not say: the refusal's reason
  (`ERROR_REASON_*`), or `drain_deadline` for a session a leaving relay cut
  (below), `session_forgotten` for one the serving machine no longer holds, or `holder_gone` for one whose serving process the relay no longer has; absent when there is none. A failure is in `last_error` before
  the application's connection ends (a TCP one reset, a unix socket closed), so an application
  that reads `/status` on the error sees why. `inspect`, `grpc` and `hints`:
  "Hints" below.
- `GET /metrics`: Prometheus text, `nfltr_connect_sessions_opened_total{e2ee}`,
  `nfltr_connect_sessions_failed_total{code,reason}`, `nfltr_connect_sessions_active`,
  `nfltr_connect_bytes_total{direction}` (counted as the bytes flow, not
  when a session ends), `nfltr_connect_open_seconds` (connection to open,
  a held open included), `nfltr_connect_first_byte_seconds` (open to the
  remote's first byte), and from the inspection
  `nfltr_connect_grpc_calls_total`, `nfltr_connect_grpc_status_total{code}`
  (the code's name, `OTHER` beyond 16) and
  `nfltr_connect_hint_evidence_total{kind}`, each per mapping
  (`internal/platform/metrics/metrics_connect.go`). Labels are bounded:
  never a path or a header value. A file with `services:` adds its
  agent's transports (`internal/platform/metrics/metrics_agent.go`, read
  from the relay client's `Agent.Stats` at scrape time):
  `nfltr_agent_link_up{transport}` (tcp, quic, dataconn, grpc),
  `nfltr_agent_link_stall_seconds_total{transport}`,
  `nfltr_agent_link_ping_rtt_seconds{transport}`,
  `nfltr_agent_reconnects_total{reason}` (move, drain, lost, dial_error)
  and `nfltr_agent_transport_fallbacks_total{from,to}`.

### Hints

A mapping whose application speaks plaintext HTTP/2 (h2c, the usual gRPC
over a mapping: its own TLS is not needed on a loopback or user-only
socket) has its sessions read as they pass, and `/status` says what the
application should change. The sidecar reads frame headers in both
directions and decodes HEADERS (HPACK) only for `:path`, `content-type`,
`grpc-timeout` and the trailers' `grpc-status`; it never reads a body
(DATA is skipped by its length) and holds no byte back. Its state is per
session: two frame headers, two HPACK tables, the open streams' flow
control windows (`cmd/nfltr/internal/connectcli/inspect.go`).

`inspect` per mapping: `h2c` (the latest session was HTTP/2 with prior
knowledge), `opaque` (anything else: the application's own TLS, another
protocol; no hints from it), `off` (`inspect: false`); absent before a
session sent bytes. `grpc`: gRPC calls (`content-type: application/grpc`),
those without `grpc-timeout`, and the calls' `grpc-status` by code name.

Each hint has a stable `kind`, a `message` saying what to change, its
`evidence` counts, and `first_seen`/`last_seen`:

| kind | evidence | message |
|---|---|---|
| `client_keepalive` | `idle_pings_under_15s`: client PINGs on a quiet connection (no stream frame for 1 s) less than 15 s after the previous one (link already notices a dead relay hop in 15 s; PINGs beside traffic, BDP or RTT estimation, are not counted); `too_many_pings_goaway`: the server's GOAWAY `ENHANCE_YOUR_CALM` / `too_many_pings` | relax or drop client keepalive: it must be ≥ the server's enforcement minimum (grpc-go: 5 min) |
| `no_deadline` | `calls`, `calls_without_deadline`; `share` and `top_paths` (the five paths most called without one, `/status` only) | set a deadline on every call |
| `connection_per_call` | `short_sessions_in_burst`: a session with at most one request that the application closed within 1 s of its last stream's end (of its start without one), the tenth such within 60 s or later; `short_sessions`, `sessions` | reuse one channel |
| `app_not_reading` | `stalls`: the remote's DATA waited over 5 s on the application's HTTP/2 window (a stream's or the connection's, from its SETTINGS and WINDOW_UPDATEs); a stall still running counts when `/status` or `/metrics` is read | read your streams |

Not hinted: an UNAVAILABLE that no retry follows (a retry may come on
another connection or not at all for a call that is not idempotent: the
sidecar cannot tell, so `grpc.status` only counts it), and idle long
streams to a `forward:` target on another host (the sidecar does not know
where the agent forwards: "Keepalives and deadlines" below).

Cost: `TestInspectCost` (`make test-connect-conformance`) runs grpc-go
through two mappings of one sidecar, inspection on and off, interleaved
over six rounds; `BenchmarkInspect` is the parser alone (`go test -bench
BenchmarkInspect ./cmd/nfltr/internal/connectcli/`). Numbers: "Verification"
below.

## Programmatic: `nfltr pipe`

```
nfltr pipe <target> [flags]
```

`<target>` is `<where>/<service>`, `<where>` a machine of the account
(`web-1/pg`) or a group of the organisation (`db/pg`); a port is never
part of it. The agent forms (`<agent>/<service>`,
`<machine>.<agent>/<service>`, `<ref>/<service>`, `<service>@<group>`,
`<agent> <port>`) are refused: the one form is `<where>/<service>`.

- stdin/stdout are the session's bytes, binary. stdin EOF is a half close:
  the remote reads EOF and its answer still arrives. The remote's half close
  closes stdout only: what pipe sends after it is still sent. pipe exits
  when both directions are done (or the remote ended the session).
- Exit 0 after an upload says the session ended cleanly, not that the far
  end has every byte: on a relayed session that end is acknowledged by the
  relay, and a relay that dropped the last bytes could acknowledge it too.
  The `close` event's `message` says which it was: `sent, not confirmed by
  the far end` (a terminal shows this line too), or `delivered, confirmed by
  the far end` where the far end said so inside the end-to-end encryption:
  a `serve --exec` command's exit status 0, an organisation's session, or
  an `nf1...` session that takes direct paths. On those two kinds of
  session exit 0 means the far program read the input's end; when that
  confirmation does not come (the relay dropped it, or dropped the input's
  last bytes: nothing tells the two apart) pipe ends with the error
  `reset`, `not confirmed: the far side may have everything`, and a
  non-zero exit. Where a part must never pass for the whole on any other
  session, have the service answer what it received (as `nfltr cp` and
  `serve --exec` do).
- The open is answered before any byte: by the agent once it has connected
  to its target, or with the typed reason it could not (the relay's own
  refusals are typed the same way), so a session that opens has reached the
  target. A refusal's message says which hop refused it (`hop 0` the relay,
  `hop 1` the agent, or with several relays the one after it) and the
  session's trace id, which the relays log too (`trace`). An agent too old
  to answer (nfltr v2.1.5 and older) takes a plain session without the
  answer; an end-to-end encrypted one needs it.
- stderr is JSON lines, one event per line (`open`, `path`, `close`, `error`), when
  it is a pipe or a file; on a terminal (a person, e.g. through ssh's
  `ProxyCommand`) only errors, as text (`nfltr: <code>: <message>`), and
  an upload nothing confirmed (`nfltr: sent, not confirmed by the far end`):

  ```json
  {"event":"open","target":"home/db","session":"s-7f3a91c2","e2ee":false,"path":"relayed","time":"..."}
  {"event":"close","session":"s-7f3a91c2","reason":"closed","message":"sent, not confirmed by the far end","bytes_in":5120,"bytes_out":812,"time":"..."}
  {"event":"error","target":"home/nosuch","code":"not_found","reason":"ERROR_REASON_AGENT_NOT_FOUND","message":"...","time":"..."}
  {"event":"error","target":"home/db","code":"reset","reason":"drain_deadline","message":"session cut at a leaving relay's drain deadline (hop 0): open a new session","time":"..."}
  ```

  `bytes_in` is what came from the remote, `bytes_out` what was sent:
  the session's bytes at this end, before any decoding. To a `serve
  --exec` service `bytes_in` therefore includes its protocol, not only the
  command's stdout: the 14-byte hello, a 5-byte header per data frame
  (stdout in chunks of at most 32 KiB) and the exit frame (5 bytes plus
  its JSON status, e.g. 38 bytes for `{"exit_status":0,"reason":"exit"}`),
  so 22 bytes echoed by `--exec -- /bin/cat` in one frame are
  `"bytes_in":79,"bytes_out":22` (catproto, `TestCloseEventCountsExecFraming`).
  `reason`, when there is one, is what the code does not say: the
  refusal's reason, `drain_deadline`, `session_forgotten` or `holder_gone` (below).
  `approve`, on an `error` event while this machine's access requests for the
  target wait for an answer, lists the command an approver runs for each
  (`nfltr access approve r-...`), ready to send them (`TestRefusalGivesTheApproversLines`).
- Exit codes (also the `code` of an `error` event):

  | exit | code | when |
  |---|---|---|
  | 0 | | session ended, both directions closed (also after SIGINT/SIGTERM); the `close` event's `message` says whether the far end confirmed what was sent |
  | 1 | `usage` | bad flags, target or config |
  | 2 | `auth` | no machine certificate, certificate refused; the machine was revoked while a session was open (reason `ERROR_REASON_UNAUTHENTICATED`); this machine's organisation enrolment exists but cannot be read (never a plain session instead) |
  | 3 | `not_found` | agent offline (or unknown) for the whole `--open-timeout` (reason `ERROR_REASON_AGENT_OFFLINE`: the open is held until then, and a session opens once the agent connects); an nf1 address no service holds (at once: the relay's answer for an address is final); service not declared (at once) |
  | 4 | `refused` | the target refused the connection; a session the E2EE policy or the service's mode refuses (a plain open of an e2ee service); an end-to-end encrypted session to an agent too old to answer |
  | 5 | `unreachable` | the relay did not answer within `--open-timeout` (or its TLS was refused); the agent could not reach its target (timeout, no route, unknown host); a relay on the way drains, lost its next hop or could not read its agent directory (held: asked again until `--open-timeout`) |
  | 6 | `reset` | the session was cut after it opened (the relay lost); reason `drain_deadline`: a leaving relay's drain deadline cut it; reason `session_forgotten`: the serving machine no longer holds the session (its nfltr restarted): open it again; reason `holder_gone`: the session's path was lost and for 3 s the relay had no connection of the process that serves it (it stopped or restarted; the relay's word, where `session_forgotten` is the machine's): open it again; reason `ERROR_REASON_ACCESS_REVOKED`: the organisation serving it revoked this machine's access while it was open (the message gives the `nfltr access request` that asks again); reason `ERROR_REASON_ACCESS_ENDED`: that access reached its own end, a grant's (the message says when, and how to ask again) or a certificate's (open the session again) |
  | 7 | `e2ee_pin_mismatch` | organisation mode: the agent is not the organisation's machine its name says, end-to-end TLS failed (a relay that swapped the machine or dropped the encryption), or the service is not in organisation mode (the message names `--plain`, which reaches it on purpose) |
  | 8 | `parent_gone` | `--exit-with-parent` saw the parent exit |
  | 9 | `balance_exhausted` | the account's prepaid balance is exhausted (relay HTTP 402, reason `ERROR_REASON_BALANCE_EXHAUSTED`): the data connection was refused, or an open session was cut. Not a bad key: top up on the dashboard and open again; `nfltr up`'s agents and `connect:` mappings keep retrying on their bounded backoff and come back by themselves |
  | 10 | `e2ee_client_refused` | organisation mode: the service refused this machine's certificate in the TLS handshake (no access rule lets it use the service, revoked or expired); not a reset |
  | 11 | `remote_failed` | `nfltr pipe` to a `serve --exec` service: the command exited non-zero, `--session-timeout` killed it, or the session was cut before the command had its whole input (the service then stops the command with its input still open, so it never runs on a part of it; reason `cut`); the `error` event carries `exit_status` (and `reason`: `exit`, `signal`, `timeout`, `cut`, `start`). A session that ends before the command's status is 6 |
  | 12 | `direct_required` | `nf1...` served with no account (`nfltr serve --address` with no key): its relay carries signalling only, so the session runs on a direct path or not at all; no direct path formed within the direct-path bound (55 s: two control exchanges and a punch retry, below the relay's 2 min for a relayed leg), or the one it had was lost (reason `ERROR_REASON_ACCOUNT_REQUIRED`, the same at both ends). An nf1 open with direct paths asked waits 60 s by default to cover that bound; a shorter `--open-timeout` ends it first with exit 5 or 3. An nf1 dial takes a direct path by default; with `--direct=off` (`direct: off` on a `connect:` mapping) it fails at once. Or the serving machine serves it with an account (`nfltr login`), whose sessions may relay. |

- `nfltr ssh` is the SSH-shaped spelling of the same session code
  (`ssh -o ProxyCommand="nfltr pipe --plain <target>"`), with these
  exit codes before ssh starts; on a terminal it prints only errors, as
  text; redirect its stderr to a file for the JSON events.

## Credentials and lifecycle (both modes)

- Credential: the machine certificate beside `NFLTR_CONFIG` (`nfltr
  login` enrols the machine once; its key never leaves it, `machine.key`
  0600) or a client certificate of the relay's mTLS provider (`--tls-cert`,
  `--tls-key`). No secret is taken on the command line; no event or error
  carries one.
- `--exit-with-parent`: Unix polls the parent pid (2s) and, on Linux, arms
  `PR_SET_PDEATHSIG` (a parent that is PID 1, a container's main process,
  is watched by that signal alone); Windows waits on the parent's process handle opened at
  start. A Windows launcher should also put the child in a Job Object with
  `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.

## End-to-end encryption

End-to-end encrypted TCP is organisation mode: both machines enrolled in
one organisation (`nfltr org join`, `docs/guides/org-enrolment.md`). Pins
(`--pin`, `pin:`, `--allow-client` and the old client key command)
are gone.

```yaml
# agent side (nfltr up, on machine home)
agent: home
services:
  vault: { tcp: 8200, e2ee: true }    # TLS ended by the agent only
  cache: { tcp: 6379, e2ee: false }   # plain: the relay can read this
  db:    { tcp: 5432 }                # the relay operator's policy decides
```

A tcp service with `e2ee: true` (`--e2ee` on `nfltr serve`) is in
organisation mode, on a machine enrolled with `nfltr org join`, and refuses
to start on one that is not. It admits the organisation's clients its
access rules let use the service (`nfltr access allow db home/vault`, signed
by the root): no rule, no session, so the relay itself cannot open a
session and reach the service. An unset service the relay's policy makes
end to end encrypted is refused the same way unless it says `e2ee: true`.

On the client the mode is the machine's own, never the relay's word:

- a machine enrolled in an organisation opens every session (`nfltr
  pipe`, `nfltr forward`, `nfltr ssh`, every `connect:` mapping)
  in organisation mode;
- an enrolment that exists but cannot be read refuses the session (exit
  2), never opens it plain;
- `--plain` on `pipe`, `forward` and `ssh`, or `plain: true` on a
  `connect:` mapping, opens that session or mapping plain on purpose; it is
  per call or per mapping only, never config-wide or by environment;
- a machine that is not enrolled opens plain sessions.

The client checks the agent's machine certificate through the
organisation's root, the name it dialled and the issuer's CRL, and
presents its own; the session ends at the certificate's NotAfter or the
CRL's NextUpdate, or when a newer CRL revokes the machine. A failed check
is exit 7 (`e2ee_pin_mismatch`), and so is a service that is not in
organisation mode (the message names `--plain`). A client outside the
service's groups (or revoked, or expired) is refused in the handshake:
exit 10 (`e2ee_client_refused`), its own code, not a reset. Enrolment,
renewal and revocation: `docs/guides/org-enrolment.md`.

- Construction: the client opens the session with `e2ee` set, reads the
  session's answer (open), then runs a TLS 1.3 client handshake inside the
  session; the agent runs the server side with its machine's organisation
  certificate and bridges the plaintext to the service's target. Each end
  accepts only a certificate of the organisation (chain to its root, the
  name, the issuer's CRL; for the agent, a client in a listed group). The key exchange is Go's default for TLS 1.3, hybrid
  post-quantum X25519MLKEM768 first.
- What it gives: the relay carries TLS records only. A relay that swaps in
  another machine's certificate, or answers and speaks plain bytes, fails the client's
  handshake: exit 7, nothing delivered (the conformance suite runs such a
  relay). Forward secrecy is TLS 1.3's. Half closes pass as TLS
  close_notify; a session that ends without one (the relay cut it between
  two records) is a reset at the client and at the service, never a clean
  end, and so is an abort at either end: the service's reset (or a read
  error at the agent) reaches the client as a reset, and the local
  application's reaches the service as one, with no close_notify sent.
  What sits behind the session reads the cut as a failure too: a TCP
  target or listener's connection is reset; `nfltr serve --exec` stops
  the command with its input still open, so it never runs on a part of
  it, and the client exits 11 with reason `cut`; `nfltr serve` in stdio
  mode leaves its output open and exits 6; an end-to-end HTTP service's
  backend connection is reset inside a request body or an upgraded
  stream. A unix socket has no reset: the program on a `unix:` target or
  listener reads an end of stream after the part that arrived, and only
  the serving machine's log (a warning naming the socket) or the client
  command's error event says it was cut, so use a TCP endpoint where a
  part must never pass for the whole.
- What it does not: the relay still sees who talks to which service, when,
  and how many bytes, and can refuse or cut any session (availability is
  not protected). The session's answer is not authenticated: a relay can
  forge a refusal (a denial of service), never a session.
- Modes: a plain open of an `e2ee: true` service is refused (exit 4); an
  organisation open of an `e2ee: false` service fails closed (exit 7,
  naming `--plain`). An unset
  service is what the relay's policy and default make it; `/status` and
  the summary say which.
- `nfltr serve <service> --forward host:port --e2ee` serves
  the target in organisation mode (needs an enrolled machine): an
  organisation session is end to end encrypted to the target `--forward`
  names, as a service's is, never to a target the relay names; a plain session is
  refused (exit 4, reason `ERROR_REASON_E2EE_REQUIRED`, the error says how
  to reach it), as a plain open of an `e2ee: true` service is. Without
  `--e2ee` it serves plain sessions only (the relay can read them;
  SSH, or an application with its own TLS). A tcp service of `nfltr up`
  without `agent:` is a plain `serve`.
- Relay operator policy (self-hosted relays: flags or environment):
  `tcp.e2ee_policy` (`TCP_E2EE_POLICY`) `require` | `allow` (default) |
  `forbid`, and `tcp.e2ee_default` (`TCP_E2EE_DEFAULT`, default false: what
  an unset service gets under `allow`). An agent whose service states a
  mode the policy forbids is refused at start with the reason, and so is a
  mapping (a plain one under `require`, an organisation one under `forbid`);
  `nfltr pipe` gets the typed refusal at the open. Nothing is ever
  downgraded. The hosted relay (nfltr.xyz) runs `allow` with
  `tcp.e2ee_default=true`: a new tcp service is end-to-end encrypted unless
  it says `e2ee: false`.
- The relay records each session's mode: its audit log (`connect.session`,
  `e2ee=true|false`) and `nfltr_relay_dispatcher_connect_sessions_total{e2ee,result}`.

### Services by name

A service an agent publishes under an organisation group is dialled by
name, `<group>/<service>`, from any machine of the organisation:

```yaml
# every instance, the same file on web-1, web-2, ... (machines of group db)
agent: pg
services:
  pg: { tcp: 5432, e2ee: true, publish: db }   # nfltr access allow app db/pg
health: { interval: 5s, timeout: 2s }   # optional; these are the defaults
# a client (a machine of group app)
connect:
  db: { target: db/pg, listen: "127.0.0.1:5432" }
```

```
nfltr services                 # every name this machine may dial, its instances and health
nfltr services db/pg           # db/pg's instances, each up or down
nfltr services --watch --json  # the listing, then one JSON line per change
nfltr pipe db/pg           # or forward, ssh
```

- `publish: <group>` needs organisation mode, and a group this machine's
  certificate holds (the agent refuses to start otherwise). `nfltr up`'s
  Access line shows the name clients dial (`nfltr forward db/pg`).
- The relay picks one online instance per session (uniform random,
  healthy first, among those the caller may reach); each connection of a
  mapping is its own pick, so a mapping is never stuck on a dead
  instance. An open session is never moved to another instance. A
  machine that wants one instance dials `<machine>/<service>`.
- The client checks the server's certificate holds group `<group>` and the
  session's TLS names the service (ALPN), never which machine. A refused
  instance (exit 7 class) is excluded and another opened until
  `--open-timeout`; an agent that ends the handshake without a certificate
  is asked again the same way, bounded by `--open-timeout`. The final
  error names every instance tried and `nfltr services <group>/<service>`.
- Health: `nfltr up` connects to each published service's target every
  `health.interval` (timeout `health.timeout`) and marks the service down
  after 2 failed connects in a row, up after 2 good ones, logging each
  change (`health: service pg down: ...`), and advertises a down service
  as the presence label `nfltr.health.<service>=down`: `nfltr services`
  shows it down and `<group>/<service>` opens go to healthy instances
  first. A relay that does not apply label updates is logged once
  (`health: the relay does not apply label updates`); the probe then
  only logs.
- A plain (unenrolled) client's `<group>/<service>` is refused locally
  (exit 1: `nfltr org join`); a name that is both a machine and a group
  is refused (exit 1: machine and group names must differ).
- `nfltr services` reads the relay's presence listing: it describes, it
  never decides what a client accepts. Exit 3 when there is nothing to
  list (with a name: no instance of it online).

### Direct paths

An organisation-mode session can leave the relay and run straight between
the two machines over UDP, under the same end-to-end TLS, and come back to
the relay when that path dies; the application sees one byte stream. Direct paths are on by
default in organisation mode: the punch tries every candidate (LAN,
observed or peer-reflexive, port-mapped), and the session stays relayed
only when no direct path works (symmetric NAT on both sides, UDP blocked,
a multi-relay organisation without cross-relay QAD, or `off` at the other
end). Among working paths a LAN path is preferred, then the lowest
handshake round trip. `off` is the only opt-out:

```yaml
# agent side
services:
  blob: { tcp: 7000, e2ee: true }  # direct: false opts out
# client side, a connect: mapping (or nfltr pipe / forward --direct=off)
connect:
  blob: { target: home/blob, listen: "127.0.0.1:7000" }  # direct: false opts out
```

- What a peer learns: each end gets the other's public address and port
  (as the relay saw it on the shared UDP socket) and its interface (LAN)
  addresses; only the organisation peer sees them, inside the control
  session, and nothing else is ever sent. `off` (`direct: false`,
  `--direct=off`) hides the machine's addresses from its peers; that
  end's sessions stay relayed.
- Precedence: a session's or service's own setting (`direct:`,
  `--direct[=on|off]`), then on. A plain session or service
  never goes direct.
- Each session starts relayed and moves once a hole is punched (a few
  seconds at most); a direct path that dies falls back to the relay within
  about 5 s, every byte delivered once and in order. A failed punch is
  retried after 20 s, 1 min, then every 10 min.
- Events (`nfltr pipe`, `forward`, `cp` and `up`'s mappings alike): each
  `open` event says the path the session opens on (`"path":"relayed"`),
  then each move is a path event naming its `session`:
  `{"event":"path","session":"s-7f3a91c2","path":"direct","peer":"203.0.113.7:41641"}`,
  `{"event":"path","path":"relayed","reason":"direct_lost"}` (paths:
  `direct`, at an address the other end says is its own; `punched`, at one
  only the relay named, as between two NATs; `relayed`; reasons:
  `withheld`, `off`, `no_qad`, `no_answer`, `refused_cert`,
  `refused_token`, `direct_lost`, `relay_lost`); a path event after a
  punch round carries the round's `attempts` (1 to 3: an attempt no
  candidate answered is followed by another), e.g.
  `{"event":"path","path":"relayed","reason":"no_answer","attempts":3}`.
  A session opened once its pair is direct moves at once, so its `open`
  may already say `direct` or `punched`; its path event comes before or
  after that `open`, or not at all when the command is done first.
  `/status` shows each
  mapping's `paths` (`{"direct":1,"punched":0,"relayed":0}`); metrics
  `nfltr_direct_sessions{path}`, `nfltr_direct_punch_total{result,nat}`,
  `nfltr_direct_fallback_total{reason}`,
  `nfltr_direct_bytes_total{path,direction}`.
- Only relayed bytes are metered (O2): `direct` bytes never reach the relay.
  `punched` ones do not either with an honest relay; one that names its own
  port as the other end's address would carry them, encrypted, and neither
  end can tell that port from a NAT's.
- The relay cannot redirect a direct path: the other end proves its
  machine certificate and a token bound to this session's TLS
  (`refused_cert`, `refused_token` otherwise; `docs/e2ee.md`).

### Datagram services (`udp:`)

```yaml
# agent side (nfltr up, agent: home), or nfltr serve dns --udp --forward 127.0.0.1:53 --address
services:
  dns: { udp: 53, address: true }
# client side
connect:
  dns: { target: "${DNS_ADDR}", listen: "udp:127.0.0.1:5353" }
  lan: { target: home/dns, listen: "udp:0.0.0.0:53", allow_sources: "192.168.1.0/24" }
```

`nfltr forward --udp <target> --listen udp:127.0.0.1:5353` is one such
mapping:

- One session (an association) per mapping carries every source
  address's datagrams as a flow of its own; the agent dials a connected
  UDP socket to its target per flow, so the target sees one source port
  per client source. The association opens at the start and again when
  one ended (its first datagram waits for that open); it ends 5 min after
  its last flow.
- A target that serves a stream (`kind_mismatch`), a wrong pin or a
  refused credential stops the mapping (`nfltr forward --udp`: exit
  1, 7, 2 or 10); an offline agent or relay does not (degraded until it
  opens). `nfltr pipe --udp` is refused: stdio has no datagram
  boundaries; `nfltr pipe` to a udp service is `kind_mismatch` (exit 1).
- Keys: `udp_idle` (a flow quiet either way this long closes, 60s),
  `udp_max_flows` (256), `udp_queue` (datagrams queued per flow toward
  the remote, 64), `max_datagram` (65535), `allow_sources` (CIDRs or
  addresses). A non-loopback listen needs `allow_sources` (else exit 1:
  open to every source, its replies reflect to spoofed addresses) and caps
  each source address's replies at 10x what it sent plus 64 KiB per 10 s.
- Nothing waits on a full queue: a datagram past a bound is dropped and
  counted. Events `flow_open` and `flow_close` (`source`, `reason`:
  `idle`, `peer_closed`, `refused`, `reset`); `/status` gives the
  mapping's `datagrams` (`flows`, `flows_total`, `flows_refused`,
  `datagrams_out`/`_in`, `bytes_out`/`_in`, `drops` by `source_refused`,
  `flows_full`, `queue_full`, `too_large`, `budget`, `target_full`,
  `closed`); metrics `nfltr_connect_datagrams_total{mapping,direction}`,
  `nfltr_connect_datagram_drops_total{mapping,reason}`,
  `nfltr_connect_flows_active{mapping}`.
- Relayed datagrams ride the association's stream: ordered and never lost
  on the wire, but a lost packet on a TCP hop delays those behind it, as
  UDP carried over TCP. A udp service takes `direct: true` (`up`) or
  `--direct on` (`serve --udp --forward`); `nfltr perf --udp
  --direct`, `forward --udp --direct` and a `connect:` udp listen
  with `direct: true` ride its direct path (QUIC datagrams) while there
  is one, as tcp mappings do (path events, `/status` `paths`).
- A flow the agent ends for a revocation (the service's address
  replaced, this machine's certificate revoked) closes with `flow_close`
  reason `revoked` (`perf --udp`: the error event's `reason`
  `revoked`, exit 6), one whose access reached its own end (a grant's, a
  certificate's) with `ended` (`perf --udp`: `ERROR_REASON_ACCESS_ENDED`,
  exit 6), not `reset`, which stays the reason of an association cut
  without one.

## What the relay sees

A plain session is TLS to the relay and plaintext inside it: `"e2ee":
false` in its `open` event and `/status` row says so. Use organisation
mode, or run the application's own TLS over the session (gRPC with TLS
credentials passes through unchanged; the conformance suite checks it).

## Sessions and the relay

Every session (`pipe`, mappings, `forward`, `ssh`) is a session of
one data connection to the relay's port: TLS, or plain TCP to a relay on
the same machine (`--tls=false`, `RPC_TLS=false`). Half closes pass both
ways on both. Answers are link's own (github.com/nfltr/link chaining: the
data connection negotiates `FeatureChain`, nfltr-relay v0.22.0 and later):
the relay forwards each session as a hop of a chain of links to the agent,
through another replica where the agent is there. On an older relay a plain
session opens without an answer (a refused one just ends) and an
end-to-end encrypted one is refused (exit 4: update the relay). `forward` sends a connection's
first bytes with its open instead of a round trip after the answer (in
organisation mode, the TLS ClientHello): the agent sends nothing before it accepted, a
refusal drops what was sent, resets the local connection and is logged
typed as before (`open <where>/<service>: ...`). `pipe` and mappings wait for
the answer, which their exit codes and held opens need. Guard:
`TestServeSendsBeforeTheAnswer` (`transportcli`).

Behind an HTTP proxy (a site whose only way out is its proxy): when
`HTTPS_PROXY` (with `NO_PROXY`) names a proxy for `https://<relay>`, the
data connection is an HTTP CONNECT through it, with Basic credentials from
the proxy URL's user info (`http://user:password@proxy:3128`), and TLS to
the relay inside; only `http://` proxies. The agent side of `nfltr up`
(gRPC) reads the same variables. The proxy must allow CONNECT to the
relay's one address (hosted: `nfltr.xyz:443`). Guards: `TestDialRelayThroughConnectProxy`
(`transportcli`), edge-2 of `make dotnet-fleet` in nfltr's examples (released binaries).

A relay that leaves (SIGTERM: a rolling restart, a deploy) drains its
clients' data connections: it tells the client to open its next sessions
elsewhere (link GOAWAY), and every open of `pipe`, a mapping, `forward`
or `ssh` from then on goes on a new data connection (another replica
where there is one; with one relay, the next open fails `unreachable`
until it is back). Sessions already open keep their bytes until the drain's
deadline (5 s before the relay's SIGKILL, half its window at least), where
each still open ends typed: pipe exits 6 (`reset`) with reason
`drain_deadline`, a mapping's session ends with an `error` event of that
reason, counted in `/status` and `/metrics`; the mapping's endpoint stays
up and its next connection opens a new session. A relay without peers
(one replica) keeps its agents until its clients' sessions ended or the
deadline cut them, then stops. nfltr v2.1.6 and older clients get no
GOAWAY (their open would fail on it): their sessions end when the relay
lets its agents go.

## Keepalives and deadlines

Measured by `make test-grpc-liveness` (grpc-go through a mapping, a private relay built from this
tree, faults from iptables, `docker pause` and a relay restart). The
numbers below are one run's.

What watches each hop:

| hop | watched by | a silent failure is noticed after |
|---|---|---|
| application <-> sidecar (local socket) | the kernel; the sidecar closes it when the session ends | at once |
| sidecar <-> relay, relay <-> agent | link's liveness, per connection (pings only while quiet) | 15 s (`LivenessDefault`); measured 14.9 s to UNAVAILABLE with no client keepalive for either hop, the server's stream ending within the same bound (14.9 s, 11.2 s) |
| agent <-> its target on the same host | the kernel | at once |
| agent <-> a `forward:` target on another host | TCP keepalive only: the agent dials with an explicit keepalive (idle 10 s, interval 5 s, 3 probes; relay SDK `client/v0.17.4`, `dialTarget`) | about 25 s (measured 25.6 s; with Go's default, idle 15 s + 9 x 15 s, it was 153 s); never for a host whose kernel still answers (a frozen VM, `docker pause`) |

Liveness is per hop. Each link connection keeps its own: the sidecar's
data connection uses the default preset, an agent its own (`keepalive:`
in its `nfltr up` file, `--keepalive`, `NFLTR_KEEPALIVE`), and a listener with none of its own adopts the
dialer's. When a hop dies, the two sides beside it notice within that
hop's bound and abort the session both ways (`CodeConnLost`, with the hop
index), so the application's local connection is reset, never closed
cleanly (a unix socket, which has no reset, is closed): about the dead hop's bound plus one trip along the path. A
leaving relay does the same at its drain deadline (`drain_deadline`;
measured 10.1 s after SIGTERM with a 10 s drain window).

After a silent drop the agent's connection to the relay is replaced once
its liveness bound passes; a drop shorter than the bound keeps the
connection, and traffic resumes when TCP retransmits (about 2 s after a
5 s drop with the default preset, 0.7 s with `keepalive: fast`, which
notices the drop within 4.5 s). Redialling, a connect attempt starts a new
TCP dial every second while the path drops packets, and the agent attempts
on one connection until it connects, so it is back within about a second
of the path's return however long the drop (relay SDK `client/v0.18.3`;
measured 0.2 to 0.7 s after drops of 5, 60 and 180 s).
A mapping holds opens while its agent is offline, up to `--open-timeout`,
so a call made during the outage is in flight when the agent returns; the
application's own retry backoff adds only past the timeout.

No deadline crosses a hop as a value: deadlines are the application's,
in its own protocol (gRPC's `grpc-timeout` reached the handler as
2,999 ms of a 3,000 ms deadline), and a cancel or a passed deadline ends
the session, which reaches every hop. The relay sets no per-hop answer
timeout; an open is bounded by the sidecar's `--open-timeout` (10 s).

What liveness cannot see: a server process that is stuck while its
transport still answers (only a deadline finds it: a handler that never
returned kept its call open past 45 s under keepalive; a 2 s deadline
ended it at 2.0 s), the plain TCP `forward:` hop (above), and a reader
that stopped reading (flow control holds it to its own session).

Recommended settings:

| setting | over a mapping | measured |
|---|---|---|
| client keepalive | off | a dead relay path is UNAVAILABLE in 15 s without it; 10 s keepalive against a default grpc-go server: `too_many_pings` GOAWAY after 31 s |
| client keepalive, `forward:` to another host with long idle streams | only as fast as the server allows: Time at or above its enforcement MinTime (grpc-go default 5 min), Timeout 20 s, no pings without streams | 60 s / 20 s: frozen host 80 s (never without); a silent host the agent's TCP keepalive finds first (25.6 s, with or without); but 60 s against a default grpc-go server gets `too_many_pings` after 181 s |
| deadlines | on every call | above |
| server enforcement, `MaxConnectionAge` | unchanged | |
| retry on UNAVAILABLE | keep, for idempotent calls | relay restart: the stream ended UNAVAILABLE at the drain deadline, a retried call succeeded 11.6 s after SIGTERM (15.7 s in another run) |
| connect timeout and deadline | above `--open-timeout` to ride out an agent's reconnect, below it to fail sooner | a mapping holds a call to an offline agent up to `--open-timeout` (10 s): the call ends at its own deadline, or UNAVAILABLE at the open timeout |

Migrating an application onto a mapping:

1. Change the target to the mapping's local endpoint; keep the code.
2. Remove client keepalive settings that existed for the network (NAT,
   load balancer idle timeouts); link keeps the relay hops alive.
3. Keep or add deadlines on every call, and the UNAVAILABLE retry for
   idempotent calls.
4. Leave the server's keepalive enforcement and `MaxConnectionAge`
   alone.
5. For a `forward:` target on another host with streams idle for
   minutes: the agent finds a silent host in about 25 s by itself; only a
   frozen one (its kernel still answers) needs a client keepalive, at or
   above the server's MinTime (raise MinTime's allowance on the server
   only if you own it), or deadlines.
6. Read the mapping's hints in `/status` ("Hints" above): they name what
   is left to change (client keepalive, calls without deadlines, a
   connection per call, streams the application does not read).
7. For a Go application, run linkvet's gRPC checks over it
   (`go install github.com/nfltr/link/linkvet/cmd/linkvet@latest`, then
   `go vet -vettool=$(command -v linkvet) ./...`): the hints see traffic,
   linkvet sees the code. It reports `stream.Recv()` in a `select` with a
   `default:` (ctx.Done() unseen while Recv waits), client streams neither
   received to io.EOF nor canceled, a missing `CloseSend`, calls on
   `context.Background()` (no deadline), and `grpc.Dial`/`NewClient` in a
   handler (a connection per request); its README has an example and the
   fix for each. Code that uses link sessions directly also gets
   linkvet's link checks, and link's debug mode (`-tags linkdebug`:
   sessions collected unclosed, concurrent Reads or Writes on one
   session, sessions idle past `LINKDEBUG_IDLE`, each with its stacks;
   nothing in a build without the tag).

## Examples

The examples (available on request, oss@nfltr.xyz) each have an
end-to-end test that `make check` there runs against released binaries.
`connect/` (README there): Python (`dial` via `subprocess`, a unix
mapping, grpcio over a unix mapping) and .NET (`dial` with a Job Object,
grpc-dotnet over a named pipe, unix socket or loopback).
`dotnet-fleet/`: a .NET 8 gRPC fleet (control plane, edge agents)
migrated onto mappings, `dial` and E2EE pins, with a $0 end-to-end test
(`make dotnet-fleet`).
`k8s-sidecar` (not yet published, until a
release carries its rollout fix): a Go app's pod on Kubernetes with the
sidecar as a native sidecar container (a unix socket in an emptyDir,
readiness from `/status`, the machine identity from a Secret), reached
from outside the cluster and reaching out of it, through rollout restart
and pod delete.

## Verification

`make test-connect-conformance` ($0): `cmd/nfltr/internal/connectcli/conformance`
runs the real `nfltr` and `nfltr-relay` against a private relay with TLS
(self-signed, pinned) and agents run by `nfltr up` in front of in-process
services: bytes and half close both ways, every exit code (4: a target
that refuses; 5: one that never answers; 7: a service not in organisation
mode, a relay that swaps in another machine or drops the encryption; 9: a
relay refusing or cutting an account whose balance is exhausted; 10: a
client the service's groups do not allow), organisation mode (`TestE2EE`,
`TestOrgMode`: machines enrolled in a test organisation, `plain: true`
and `--plain`) sessions, mappings and their status and metrics, the relay's E2EE policy
(require, forbid, default on), parent death, reset
when the relay dies, flow control (a client that never reads stalls the
remote writer; sidecar RSS bounded), TCP and unix endpoints (0600), an
offline remote (held until `--open-timeout`; an agent back within it gets
the bytes), `/status`, `/metrics`, startup all-or-nothing, drain,
a relay that drains (`TestRelayDrain`: sessions kept to the deadline, then
dial exit 6 with reason `drain_deadline`, the mapping's event, status and
metric, its next session through the relay that came back),
grpc-go through mappings and dial (plain and end-to-end encrypted), the
cost of E2EE (`TestE2EECost`: throughput and round trip, e2ee off and on;
`CONNECT_CONFORMANCE_OUT` keeps them as JSON), and the examples (Python always; grpcio
with `CONNECT_EXAMPLES_PYTHON` naming an interpreter that has it; .NET when
`dotnet` is on `PATH`). `CONNECT_CONFORMANCE_COUNT=3` repeats it. Windows:
the pipe and parent-watch code compiles in the target's `GOOS=windows go vet`
and has Windows-only tests (`localendpoint/pipe_windows_test.go`); this
repository has no Windows CI runner yet, so they run only on a Windows host.
