# `nfltr up`: many services, one process

Code: `cmd/nfltr/internal/upcli/`.

Available since v1.0.679: one agent per service, and one agent for all
services (`agent:`).

## When to use

Several local services to expose from one machine (a web app, an API, a
webhook receiver, a database): one process, one config file, one supervisor
unit, instead of one `nfltr http` / `nfltr serve` per service.

## Config

```yaml
services:
  web:  { http: 3000 }
  api:  { http: 8080, share_auth: "alice:${API_PASS}" }
  hook: { http: 9000, share_preset: webhook, allow_path: [/github] }
```

- The map key is the service name and its agent name (a DNS label).
- A tcp or udp service is a service under `agent:` (below): without it
  `nfltr up` refuses the file ("a tcp service is a service under
  agent:"). Another machine reaches it as `<machine>/<service>`.
- `http: <port|url>` picks the command; every other key is
  that command's flag with `_` for `-` (`share_ttl` is `--share-ttl`). A
  repeatable flag (`route`, `allow_path`, `share_header`) takes a list.
- Process-wide settings are not per-service keys: `name`, `server`,
  `http_addr`, `tls*`. Use `nfltr up --server`, `--http-addr`, or the
  environment (`NFLTR_CONFIG`, `RPC_TLS`, `NFLTR_TLS_CERT_FILE`, ...). `AGENT_ID` in the environment is refused
  (it would give every service one name).
- Flag defaults from the environment (`NFLTR_MODE`, `SHARE`, ...) apply to
  every service, as they do to each single command. Each http service gets
  `--health-addr 127.0.0.1:0` unless it sets `health_addr`.
- `approvals: 127.0.0.1:<port>` (top level; a loopback address or
  `unix:<path>` only) serves the organisation's approvals page on this
  member machine: put your own TLS and domain in front of it. An approver
  enrolled with `nfltr access approvers --enrol` approves, denies and
  revokes grants there with a passkey, and only an enrolled approver's
  phone reads its list. A vendor's request is approved with `nfltr access
  approve` on the approver's machine, not there (`web/docs/guides/organisations.md`
  "Approve, deny and revoke with a passkey").
  A file may hold only this key.

## Validation (one option model)

`Load` turns each service into the argument list of its command and parses
it with that command's own parser (`tunnelcli.ParseHTTPArgs`,
`transportcli.ParseTCPArgs`): mode selection, `--allow-path`/`--route`
against end-to-end TLS, passthrough conflicts, port and certificate checks
are the single commands' checks. Before that, each key is looked up in the
command's flag set (`HTTPFlagSet`, `TCPFlagSet`) and its value set on it, so
an unknown key or a bad value names the service and key. Every problem is a
`*upcli.ConfigError` (service, key, message, never a secret value) and
nothing connects.

## Secrets

`${VAR}` in any value is replaced from the environment; an unset or empty
variable is an error. A literal secret in `share_auth`, `basic_auth` (the
password part), `share_bearer` or `share_header` (the value part) is refused
when the file is readable by group or others (not checked on Windows).

## Runtime

- Each service runs the single command's runtime (`tunnelcli.Run`,
  `TCPService.Run`): share URL, E2EE, reconnects, banners on stderr.
- Startup is all or nothing: a service that ends before its first connection,
  or does not get the share URL it asked for, stops all; exit 1.
- After startup the summary table goes to stdout (`SERVICE TYPE AGENT ACCESS
  NOTE`), then, after a blank line, one "From another computer" line per tcp
  or udp service: its forward command with a local port picked from the
  target's (the same from 1024, else 8000 above it) and what to open on it
  by the target's well-known port (a browser, VLC for RTSP, ssh, psql). Each
  tcp or udp service also declares its target's port
  as a connect label (`nfltr.port.<service>`) for the
  dashboard's "How to use" card; never the target's address. A service that ends later is logged and the others keep running;
  when every service has ended by itself the exit code is 1.
- SIGINT/SIGTERM stop all services; exit 0. Each published service leaves
  the relay at once (a new session finds it offline) and lets the sessions
  already open through it run until they end or `--drain` (default 5s)
  passes; the process exits once they ended. When another process has
  taken the agent over at another replica of the relay (a rolling update),
  the relay keeps the old one's sessions for 30 s and the `--drain`, up to
  10 minutes of it; a relay from before v2.1.144 keeps them 30 s. The
  process warns when it stops if that is shorter than its `--drain`.
- On a machine in an organisation, `nfltr up` keeps its organisation
  certificate renewed while it runs. A file that serves something (a service
  or `agent:`) also follows the organisation's CRL, access rules and member
  log between sessions. A file of `connect:` mappings only (or an empty one)
  serves nothing: it renews the certificate and follows nothing, so it uses
  the relay only to renew it, about every 12 hours, and each of its sessions
  takes the CRL and the access rules when it opens. A rule or a revocation
  made meanwhile reaches it at its next session, as for `nfltr forward`.
  A reload (SIGHUP) that adds a service starts the following; it stops at
  the next restart. The organisation's issuer on the same machine is always
  served (test: `TestForwardKeepsItsOrgCertificate`,
  `TestKeeperRenewOnlyIsSilentBetweenRenewals` in relay `org/orgenrol`).
- With nothing served, a machine whose organisation name is not its relay
  account machine's name (a join that did not finish, then a join under
  another name) runs on with a warning; a service would be refused until the
  names agree, and `nfltr up` with a service exits 1 as before
  (`TestKeepOrgMachineNameMismatchWarnsWhenServingNothing`).

## Connections and memory

One gRPC connection per agent, as each single command has (E2EE/TCP
sidecars share it). Several agent identities could share one connection
(identity is per stream), but both runtimes own and close their connection
on every reconnect cycle, and one shared connection would make one agent's
stream failure reconnect all of them; without `agent:` they stay separate.

Measured on macOS arm64 (dev build, idle agents on a local relay, 7 http
with share URL and verified E2EE + 3 tcp): `nfltr up` with 10 services
42 MiB RSS, 10 relay connections, 18 threads; 10 single-command processes
367 MiB (37 MiB each); one service alone in `nfltr up` 37 MiB, so about
0.5 MiB per further service.

## One agent identity for all services (`agent:`)

`agent: <name>` at the top of the file runs
every service under that one agent, `<name>/<service>`, over one gRPC
connection (one ConnectHTTP stream, one ConnectTCP tunnel). Without
`agent:` the file runs as above, one agent per service.

```yaml
agent: home
mode: inspectable          # optional: verified (default) or inspectable
services:
  web: { http: 3000 }
  api: { http: 8080, share_auth: "alice:${API_PASS}" }
  db:  { tcp: 5432 }
  k8s: { tcp: 6443, forward: "kubernetes.default.svc:443" }
  status: { tcp: 1, forward: "unix:/run/myapp/status.sock" }
```

- Service names are DNS labels starting with a letter (a name never reads
  as a port).
- Per service only these keys apply: http `share`, `no_share`, `share_auth`,
  `share_bearer`, `share_header`, `share_ip_allowlist`, `share_preset`,
  `share_ttl`, `share_login` and `share_login_allow` (sign-in in front of
  the link; needs `mode: inspectable`); tcp `forward`: `host:port`, or `unix:/absolute/path` (a
  unix socket the agent dials, under `agent:` only; the `tcp:` port is
  then only the service's advertised number), `e2ee`
  (`e2ee: true` is organisation mode, the only end-to-end encrypted tcp
  mode: it admits the organisation's clients its access rules let use the
  service, `nfltr access allow`), `direct`,
  and `publish: <group>` (dialled by name as `<group>/<service>`; its
  target is probed every `health.interval`, top-level
  `health: { interval: 5s, timeout: 2s }`: `docs/guides/connect-sidecar.md`
  "Services by name"), `identity: http` or `identity: proxy-v2` (organisation
  mode only: the target learns who called from the client's certificate;
  `http` sets `Nfltr-Machine`, `Nfltr-Person`, `Nfltr-Groups`,
  `Nfltr-Service` and the signed `Nfltr-Assertion` on every request after
  deleting every `Nfltr-*` and `X-Nfltr-*` header the client sent,
  `proxy-v2` sends a PROXY protocol v2 header with the same in TLVs; the
  top-level `identity_jwks: host:port` serves the assertions' key set at
  `/.well-known/nfltr/jwks.json`, over plain HTTP on a loopback address
  and HTTPS only on any other, under the machine's organisation
  certificate: `web/docs/guides/organisations.md`
  "Who called"),
  `fresh: <duration>` (organisation mode only, `2h` to `24h`: the
  service refuses and cuts its sessions once the organisation's CRL this
  machine holds was signed that long ago, a relay withholding every newer
  one; unset: the CRL's own day; relay `spec/enrol/CrlCarriers.tla`
  FreshBound; `web/docs/guides/organisations.md` "Revoke a machine"),
  and `address: true` (a capability address `nf1…`:
  reached with no account by `nfltr pipe|forward|cp|perf
  --address-file <file holding nf1…>` (never on argv: refused), end to
  end; not with `publish` or `e2ee: false`; with `direct`
  its sessions whose client asks (`--direct`) move to a direct path, off
  unless given; with
  `relay_cap: <size>` (`4GiB`, `500MB`) what the relay carries a UTC day
  for the address's sessions (but those opened with your own account),
  past which they are refused (exit 4) until 00:00 UTC (unset: the
  relay's `nf1.relay_cap`, 4 GiB; `0` refuses every one, as a session
  starts relayed);
  with `browser_direct: true` (tcp, with an account) browser visitors (the
  nfltr extension) may open streams on WebRTC data channels to this
  machine, which shows them its addresses, and `browser_stun: host:port`
  names the STUN server its answers use (none unless given: host
  candidates only), off unless given; served by `nfltr browser up`
  (nfltr-browser, `nfltr update --apply --with browser`: nfltr itself
  links no WebRTC and refuses the key);
  minted at
  the first start, printed once, kept in an owner-only file beside the
  config, `nf1/<agent>.<service>.key`; `nfltr serve <service> --agent
  <agent> --show-address` prints it, `--new-address` replaces it; an
  address made before nfltr bound addresses to their key, which relays
  no longer take, is refused at the start with a message naming
  `--new-address`); http
  `e2ee_cert`/`e2ee_key` (below). A `udp: <port>` service (under `agent:`
  only; `forward: host:port` for another target) is a datagram service of
  the same keys but `direct` and `publish` (not served yet): each
  client's association carries its flows, each a connected UDP socket to
  the target; clients reach it with `nfltr forward --udp` or a
  `udp:` `connect:` listen (`docs/guides/connect-sidecar.md` "Datagram
  services"); `udp: perf` is a
  datagram echo for `nfltr perf --udp`. `direct: true` on a `udp:
  <port>` service lets `nfltr perf --udp --direct` take a direct path
  (not on `udp: perf`, a queued service). An `exec: [argv...]` service
  (under `agent:` only) runs that program for each admitted session, the
  session's bytes its stdin and its stdout sent back, ending with its
  exit status (`nfltr pipe <machine>/<service>` exits 11 on a
  non-zero one): no shell, no argument from the client, an environment
  of `PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TERM`, `TMPDIR`,
  `TZ` and `XDG_RUNTIME_DIR` only. It needs `e2ee: true` (the
  organisation's rules admit each session, and its access record is
  written, before the program starts) or `address: true`;
  `max_sessions` (default 1) and `session_timeout` (default none) bound
  it. A session's end (the client gone, a revoke, the agent stopping)
  kills the program's process group; the program's exit ends the
  session and kills what it left in its group
  (`nfltr serve --exec`
  serves the same). A process group is not a boundary: a process that
  leaves it (`setsid`) outlives the session. On Windows the session's
  end ends the program itself, not the processes it started. To end
  every process a program starts, serve it as its own user (below). Anything else (`mode`, `route`, `basic_auth`,
  `allow_path`, `acme_domain`, ...) configures the single runtime and is a
  `ConfigError` per service; `mode` is a top-level key. `passthrough` is
  refused. Everything else is the single commands' validation, as above.
- Certificates: an http service's `e2ee_cert`/`e2ee_key` is that service's
  own E2EE certificate; its E2EE share sessions alone end with it. A tcp
  service's E2EE ends with this machine's organisation certificate. A
  service without one takes the
  agent's: `NFLTR_E2EE_CERT`/`NFLTR_E2EE_KEY` from the environment when
  set, else a self-signed one generated at start. An agent with an http
  share and no certificate holds none: the share's host name is the
  relay's, which ends its TLS. The environment's certificate is
  the default of every http service that sets none, a share's included, so
  a box with an E2EE share on its own name and a share for browsers puts
  the certificate on the one service and leaves the environment unset:

  ```yaml
  agent: home
  services:
    app: { http: 3000, e2ee_cert: /etc/nfltr/app.crt, e2ee_key: /etc/nfltr/app.key }
    web: { http: 8080, share_auth: "friend:${FRIEND_PASS}" }  # public certificate
    db:  { tcp: 5432, e2ee: true }        # organisation mode: nfltr access allow
  ```

  Without `agent:` each service is its own agent with its own certificate
  in the same way (`e2ee_cert` on the service, else the environment's).
- Each http service with a share gets its own share URL; the share reaches
  that service only. A share URL ends only after its lifetime (the relay's
  `http.share_ttl`, 24 h on nfltr.xyz, or `share_ttl`) passes with no
  visit; a visit moves its end, an agent restart keeps it. An expired link
  is logged and listed `expired` under `shares` in `/status`; restart for
  a new one. tcp services: `nfltr forward <machine>/db --listen :5432` (`<machine>` the serving machine's relay name; owner only).
- The agent's service table (the file) is the only set of targets it dials:
  a relay-provided address, an undeclared service or a service of the wrong
  kind is refused (the session is closed, logged with
  `tcp tunnel: service session refused` and counted).
- The relay must accept the services (`x-nfltr-services` in its ConnectHTTP
  response header). An older relay does not: `nfltr up` stops with an error
  saying so (remove `agent:` to run one agent per service). It never falls
  back to whole-agent routing.
- Single relay instance: the declaration lives on the relay pod that holds
  the agent's ConnectHTTP stream; a service share or `/connect` through
  another pod is refused (fail closed). The hosted relay is one VM, and
  `nfltr relay serve` is one process.
- Summary rows: `AGENT` is the agent's id and service; tcp access is
  `nfltr forward <machine>/<service> --listen <endpoint>` (a published
  service: `<group>/<service>`).

### An exec service as its own user (sharing an agent)

An `exec:` program runs as `nfltr up`'s user, and that user holds the
machine's key and its organisation state. Whoever is attached to the
program (a person typing, or an agent with a file-reading tool) can read
them: `make smoke-test-demo` row 28 shows a program served this way
reading the serving machine's `machine.key`. To share an agent (Claude
Code or any program), run it as a separate low-privilege user. Put
`sudo -n -u <user> -- /usr/local/bin/nfltr exec-guard` at the start of
its argv, written exactly so, and add a sudoers line that lets the
serving user run that command, and `nfltr exec-guard --sweep`, as that
user with no password. `nfltr` needs no setting for this. The user must
serve exactly this one service, one session at a time (`max_sessions:
1`, the default; more is refused), have no sudo rights and no setuid
helpers of its own, and be denied cron, at and lingering (systemd
`loginctl enable-linger`): each session's end kills every process of
that user, and anything those could start outside the session would
outlive it.

```sh
# Linux (Debian/Ubuntu): the user, and the line (alice runs nfltr up)
sudo useradd --system --create-home --shell /usr/sbin/nologin nfltr-agent
echo 'alice ALL=(nfltr-agent) NOPASSWD: /usr/local/bin/nfltr exec-guard /usr/local/bin/claude, /usr/local/bin/nfltr exec-guard --sweep' | sudo tee /etc/sudoers.d/nfltr-agent
echo nfltr-agent | sudo tee -a /etc/cron.deny /etc/at.deny
sudo chmod 0440 /etc/sudoers.d/nfltr-agent && sudo visudo -cf /etc/sudoers.d/nfltr-agent
```

```yaml
agent: build-1
services:
  claude: { exec: [sudo, -n, -u, nfltr-agent, --, /usr/local/bin/nfltr, exec-guard, /usr/local/bin/claude], e2ee: true }
```

On macOS, create the user in System Settings (Users & Groups) or with
`sudo sysadminctl -addUser nfltr-agent`, then add the same line with
`sudo visudo -f /etc/sudoers.d/nfltr-agent`. A systemd `User=` or a launchd
`UserName` does not do this: it sets the user of `nfltr up` itself, and
`nfltr up` must run as the user that holds the key.

Row 28b runs this recipe on a Linux host that has such a user
(`DEMO_AGENT_USER`, default `nfltr-agent`). The program runs as `nfltr-agent`, and
reading the serving user's `machine.key` fails with `Permission denied`.
That holds even when the directories above the key let any user pass,
because nfltr keeps its own files to its user. The session is admitted
and recorded as before. `nfltr up`'s user cannot signal another user's
processes, and sudo signals only its own child, so `nfltr exec-guard`
(`nfltr exec-guard --help`)
is that child: it runs the program as the separate user, passes the
session's end on to it, and once the program exits or sudo is gone
kills every process of that user (`kill(-1)`), a process that left the
program's group (`setsid`) included. A second session of that user
while one runs is refused. The program could kill its guard first, so
`nfltr up` also runs `sudo -n -u nfltr-agent -- nfltr exec-guard
--sweep` (the same kill) when it starts serving and after every session;
if that sweep fails, it refuses every later session with
`sweep_failed` until it restarts, and its log says why. A session that
arrives while the last one ends (its program gone, the sweep after it
still running) waits for that end (a sweep is stopped after 30 s) and is then
served, not refused. `--sweep` kills
nothing unless sudo ran it for a user other than its caller, and not
root. Row 28c checks that the program and the
processes it started in the background end when the client is killed,
when `nfltr up` is killed and when the grant is revoked, each leaving no
process of `nfltr-agent`. Without `exec-guard` in the argv those
background processes run on after the session. The execsvc tests check,
in a Linux user and pid namespace, that a `setsid` process ends with the
session, with a cut and after the program killed its guard. If `nfltr
up` is killed after the program killed its guard, a `setsid` process
runs until `nfltr up` starts again and sweeps. The macOS
steps have not been run by a test.

What the separate user can still do is everything that user can do,
plus whatever the program's tools allow: read any file it can read
(world-readable files, and other users' files their modes allow, such as
a Linux home left at 0755), write its own home, reach the network, and
run commands if the program has a shell tool. Give it its own sign-in
(the agent's own credentials live in its home, not yours), and keep
anything it must not see out of world-readable places.

### Reaching a fleet's services by name

An admin's or the owner's machine enrolled in the organisation reaches the services of
the machines it may dial by their names, as mappings or as local names:

```yaml
connect:
  canary-db:  { target: canary/pg, listen: "127.0.0.1:15432" }
  prod-ssh:   { target: prod/ssh,  listen: "127.0.0.1:2222" }
local_names: on   # also pg.canary.<org>.nfltr.internal, ssh.prod.<org>.nfltr.internal
```

`canary` and `prod` are the serving machines' relay names (`nfltr
machines`); each runs its services under `agent:`. The local names need
the OS to send `nfltr.internal` to the stub (`nfltr up`'s status row
names the file to write; the macOS one-time install is not built yet).

Measured (macOS arm64, dev build, idle, 7 http with share URL and E2EE + 3
tcp): `nfltr up` with `agent:` 36 MiB RSS and 1 relay connection, against
39 MiB and 10 connections without it. Relay: 9 goroutines and about 45 KiB
per identity, about 4.5 KiB per service, against 59 KiB per standalone
`nfltr http` agent (`TestRelayMemoryPerIdleAgent/services`, now in nfltr-relay's
`relaytest/nfltrclient`, not yet run by a gate).

## Verification

`go test -mod=vendor -race -count=1 ./cmd/nfltr/internal/upcli/`:
config table tests (negative cases, secret-file permissions, env expansion)
and `TestUpThroughLocalRelay` (embedded relay: 2 http + 1 tcp, share URLs
reach their backends, a protected share needs its credentials, the owner's
`forward` echoes through the tcp service, startup failure stops all, a
later failure leaves others running, no leaked goroutines).

`agent:`: `TestLoadAgentMode`, `TestLoadAgentModeFailsClosed` and
`TestUpAgentThroughLocalRelay` (embedded relay: each service's share reaches
its own backend whatever path or forged `X-Nfltr-Service` header the visitor
sends, the protected one only with its credentials; no share for the whole
agent, a tcp or an undeclared service; `/connect/home/<port>`, an http and an
undeclared service refused; `forward home/db` echoes). Agent allow-list:
`go test ./agent -run 'ServiceTable|ServiceShare'` in `client/` of
the relay SDK; relay, two accounts and E2EE through both SNI fronts:
`go test ./core/session ./internal/adapters/inbound/relay -run
'Service|DeclaredServices|ShareSubject|ConnectAddressesServices'` in
nfltr-relay (closed).
