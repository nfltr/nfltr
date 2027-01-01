# nfltr CLI Reference

`nfltr` connects your machines to the hosted relay at nfltr.xyz. Use it to
share local services, files and shells over encrypted tunnels.

The command reference below is generated from the `nfltr` binary (the command
registry and each command's `--help`); the public page
[nfltr.xyz/docs/cli](https://nfltr.xyz/docs/cli) is generated from the same
source. Do not edit it by hand: run `make docs-generate`. Operator-only
commands (self-host key files) are left out; list them with
`nfltr docs generate --all`.

## Quick Start

```bash
# 1. Enrol this machine (a browser sign-in; headless: --code-file -).
nfltr login

# 2. Share a local service: prints a share URL.
nfltr http 8080
```

## Installation

Download the binary for your platform from [nfltr.xyz](https://nfltr.xyz)
(`nfltr-darwin-arm64`, `nfltr-darwin-amd64`, `nfltr-linux-amd64`,
`nfltr-linux-arm64`, `nfltr-windows-amd64.exe`, `nfltr-windows-arm64.exe`),
make it executable and put it on your `PATH`. `nfltr update` updates it in place.

## Commands

<!-- BEGIN GENERATED: nfltr docs generate. Do not edit; run `make docs-generate`. -->
## `nfltr http`

Expose a local HTTP service

```
nfltr http <port> [flags]
```

Tutorials: [Share a local app](https://nfltr.xyz/docs/guides/share-local-app)

| Flag | Default | Description |
|---|---|---|
| `--acme-domain domain` | — | obtain Let's Encrypt certificate for domain (implies --e2ee; requires port 443 reachable) |
| `--agent string` | `this machine's name, then -http` | agent identity |
| `--allow-path /prefix` | — | forward only requests under this path /prefix (repeatable; e.g. a single webhook endpoint); any other path gets 404 without reaching the local service. Every path by default. Turns off end-to-end TLS, since the agent must see each request |
| `--basic-auth user:password` | `$NFLTR_BASIC_AUTH` | require HTTP Basic Auth user:password for all incoming requests (optional) |
| `--dotfiles` | — | with a directory: serve names starting with a dot too (.well-known, but also .env and .git) |
| `--duration seconds` | — | maximum runtime in seconds (0=unlimited) |
| `--e2ee` | `true` | end TLS on this machine, not on the relay, where this machine has a certificate: --e2ee-cert/--e2ee-key or --acme-domain for a share link's host name, or a generated self-signed one for clients that pin it when there is no share link (--share=false); a share link without such a certificate has its TLS ended by the relay, which can read its traffic |
| `--e2ee-cert file` | — | TLS certificate file for E2EE termination (implies --e2ee) |
| `--e2ee-key file` | — | TLS key file for E2EE termination (implies --e2ee) |
| `--health-addr address` | `127.0.0.1:0` | health check HTTP endpoint address |
| `--host-header Host` | `preserve` | Host your service gets: preserve (the public host the visitor asked for) or rewrite (your service's own host, for dev servers and virtual hosts that accept only that); X-Forwarded-Host carries the public host either way |
| `--http-addr address` | — | HTTP address of the relay for share and control-plane APIs |
| `--insecure-skip-verify` | — | skip TLS verification for local service |
| `--intercept` | — | live-print request/response summaries to stderr (traffic inspector); needs --mode inspectable |
| `--keepalive preset` | — | how the agent notices a relay gone silent: preset default, fast, nat, datacenter, mobile, or interval=<duration>,timeout=<duration> (default: default, dead within 15s; NFLTR_KEEPALIVE) |
| `--labels key=value` | — | comma-separated key=value labels for fleet matching (e.g. fleet=web,zone=us-east) |
| `--mode verified` | — | tunnel mode: verified, `inspectable` or `passthrough` (preferred over --e2ee). passthrough: the relay and the agent pass the client's TLS on to your HTTPS service, which holds the certificate for the share host name |
| `--no-share` | — | disable automatic share URL |
| `--record` | — | capture request/response traffic to a file for later replay; needs --mode inspectable |
| `--record-file file` | — | output file for captured traffic (default: nfltr-capture-<timestamp>.json) |
| `--replace` | — | take the agent over from another nfltr process serving it on this machine (that one exits 13); without it a second one is refused (exit 14) |
| `--retries attempts` | `12` | connection retry attempts |
| `--retry-wait seconds` | `5` | seconds between connection attempts once an outage passes a minute, doubling on repeated failures (a second at most before that) |
| `--route /prefix=port` | — | path route: /prefix=port or `/prefix=url` (repeatable); the prefix is stripped and the rest appended to the URL's path (/hook=http://localhost:9000/github sends /hook/x to /github/x); needs --mode inspectable |
| `--server address` | `$NFLTR_SERVER, else nfltr.xyz:443` | relay gRPC address (host:port) |
| `--share` | `true` | request a public share URL after connecting (default: true) |
| `--share-auth user:password` | `$NFLTR_SHARE_AUTH` | HTTP Basic Auth user:password for share URL visitors |
| `--share-bearer token` | — | require Bearer token for share URL visitors |
| `--share-header Header=Value` | — | require HTTP Header=Value for share URL visitors (repeatable) |
| `--share-ip-allowlist IP/CIDR` | — | comma-separated IP/CIDR allowlist for share URL visitors |
| `--share-login` | — | share URL visitors must sign in to the relay's accounts as this machine's owner (or a --share-login-allow email); not with an agent certificate (--e2ee-cert, --acme-domain) or --mode passthrough |
| `--share-login-allow emails` | — | comma-separated emails a --share-login share also admits |
| `--share-preset public` | — | share workflow preset: public, `review`, or `webhook` |
| `--share-ttl duration` | — | how long the share URL lives without a visit, duration (for example 30m or 2h; default and cap: the relay's, 24h on nfltr.xyz); each visit starts it again |
| `--timeout seconds` | `60` | local service request timeout in seconds |
| `--tls` | `true` | enable TLS for the gRPC connection |
| `--tls-ca file` | — | CA bundle file |
| `--tls-cert file` | — | client certificate file for mTLS |
| `--tls-key file` | — | client key file for mTLS |
| `--token-file file` | — | read an identity provider's token (the relay's OIDC identity provider), never an nfltr key, from this file (mode 0600 on Unix; read again at each connection, so a token helper may rewrite it; default $NFLTR_TOKEN_FILE); it is the credential instead of this machine's certificate |
| `--transport transport` | — | how the agent's sessions reach the relay: transport tcp, quic, auto (tcp: link over TLS/TCP; quic: QUIC over UDP, TCP when it fails; auto: both raced, QUIC first); the gRPC stream when neither connects (default: tcp; NFLTR_TRANSPORT) |
| `--verbose` | — | enable verbose per-request logging |

Example:

```bash
nfltr http 8080
```

## `nfltr pipe`

One session to a remote service on stdin/stdout, with JSON events and exit codes

```
nfltr pipe <target>
```

Tutorials: [SSH to a machine behind NAT](https://nfltr.xyz/docs/guides/ssh-behind-nat) · [Send files and messages](https://nfltr.xyz/docs/guides/send-files-and-messages)

| Flag | Default | Description |
|---|---|---|
| `--address-file file` | — | read the target, an nf1... address, from this file (mode 0600 on Unix), or from stdin with - (not pipe's: its stdin is the session); an address is a secret, refused on the command line |
| `--cert-sha256 fingerprint` | — | accept only the relay certificate with this SHA-256 fingerprint; without it a pin saved by nfltr login --relay --cert-sha256 applies |
| `--direct` | — | move sessions to a direct path to the agent's machine when one can be punched, relayed when none works (organisation mode or an nf1... address; not when the agent's service is off): the agent learns this machine's public and LAN addresses and this one the agent's; --direct=off relayed only; without it the machine's org_direct (its config file), on when unset; an nf1... address served with no account runs on a direct path only, so with --direct=off, or when no direct path works, it exits 12 direct_required |
| `--exit-with-parent` | — | end the session and exit 8 when the process that started pipe exits |
| `--open-timeout duration` | `10s` | give up opening the session after this duration; an offline agent is waited for until then (exit 3, else 5); an nf1 address defaults to 60s unless --direct=off, the direct-path bound of an address served with no account (exit 12 at 55s) |
| `--org id` | — | the target is a machine of the organisation with this id (o-...), which granted this machine access (nfltr access grants names it); without it a target is always your own organisation's |
| `--plain` | — | open this session plain on purpose (the relay can read it), to a service that is not in organisation mode; without it an enrolled machine's session is end to end encrypted in organisation mode |
| `--server address` | `$NFLTR_SERVER, else nfltr.xyz:443` | relay address (host:port) |
| `--tls` | `true` | use TLS for the relay connection |
| `--tls-cert file` | — | client certificate file the relay's mTLS identity provider authenticates (with --tls-key), instead of this machine's certificate |
| `--tls-key file` | — | client key file for --tls-cert |
| `--token-file file` | — | read an identity provider's token (the relay's OIDC identity provider), never an nfltr key, from this file (mode 0600 on Unix; read again at each connection, so a token helper may rewrite it; default $NFLTR_TOKEN_FILE); it is the credential instead of this machine's certificate |
| `--udp` | — | refused: stdio has no datagram boundaries (nfltr forward --udp) |

Example:

```bash
nfltr pipe home/db < query.bin > answer.bin
```

## `nfltr forward`

A local endpoint whose every connection is one session to the remote service; --udp: a datagram listener for a udp service

```
nfltr forward [--udp] <target> --listen <endpoint>
```

Tutorials: [SSH to a machine behind NAT](https://nfltr.xyz/docs/guides/ssh-behind-nat)

| Flag | Default | Description |
|---|---|---|
| `--address-file file` | — | read the target, an nf1... address, from this file (mode 0600 on Unix), or from stdin with - (not pipe's: its stdin is the session); an address is a secret, refused on the command line |
| `--allow-sources CIDRs` | — | udp: listen: the source CIDRs it answers (comma separated); required on a non-loopback listen, which then also caps each source's replies at 10x what it sent plus 64 KiB per 10 s |
| `--cert-sha256 fingerprint` | — | accept only the relay certificate with this SHA-256 fingerprint; without it a pin saved by nfltr login --relay --cert-sha256 applies |
| `--direct` | — | move sessions to a direct path to the agent's machine when one can be punched, relayed when none works (organisation mode or an nf1... address; not when the agent's service is off): the agent learns this machine's public and LAN addresses and this one the agent's; --direct=off relayed only; without it the machine's org_direct (its config file), on when unset; an nf1... address served with no account runs on a direct path only, so with --direct=off, or when no direct path works, it exits 12 direct_required |
| `--exit-with-parent` | — | stop and exit 8 when the process that started forward exits |
| `--listen endpoint` | — | local endpoint: host:port (a host-less :PORT binds 127.0.0.1; name a host such as 0.0.0.0 to serve other machines), unix:<path> (a 0600 socket in a directory only you can write to) or pipe:<name> (Windows named pipe, current user only) |
| `--log-format string` | `text` | events on stderr: text or json |
| `--max-datagram bytes` | — | udp: listen: the largest datagram in bytes (default and at most 65535); a larger one is dropped |
| `--open-timeout duration` | `10s` | give up opening the session after this duration; an offline agent is waited for until then (exit 3, else 5); an nf1 address defaults to 60s unless --direct=off, the direct-path bound of an address served with no account (exit 12 at 55s) |
| `--org id` | — | the target is a machine of the organisation with this id (o-...), which granted this machine access (nfltr access grants names it); without it a target is always your own organisation's |
| `--plain` | — | open this session plain on purpose (the relay can read it), to a service that is not in organisation mode; without it an enrolled machine's session is end to end encrypted in organisation mode |
| `--server address` | `$NFLTR_SERVER, else nfltr.xyz:443` | relay address (host:port) |
| `--status endpoint` | — | serve GET /status (JSON: this mapping as nfltr up's mappings row, with a udp listen's flows and drops by reason) and GET /metrics on a local endpoint: 127.0.0.1:<port>, unix:<path> or pipe:<name> |
| `--tls` | `true` | use TLS for the relay connection |
| `--tls-cert file` | — | client certificate file the relay's mTLS identity provider authenticates (with --tls-key), instead of this machine's certificate |
| `--tls-key file` | — | client key file for --tls-cert |
| `--token-file file` | — | read an identity provider's token (the relay's OIDC identity provider), never an nfltr key, from this file (mode 0600 on Unix; read again at each connection, so a token helper may rewrite it; default $NFLTR_TOKEN_FILE); it is the credential instead of this machine's certificate |
| `--udp` | — | the target is a udp service; --listen is udp:host:port |
| `--udp-idle duration` | `60s` | udp: listen: close a flow (one source address) with no datagram either way for this duration |
| `--udp-max-flows flows` | — | udp: listen: at most this many open flows (default 256); a new source past it is dropped |
| `--udp-queue int` | — | udp: listen: datagrams queued per flow toward the remote (default 64); past it a datagram is dropped |

Example:

```bash
nfltr forward home/db --listen 127.0.0.1:5432
```

## `nfltr ssh`

Run ssh to a service nfltr serve --ssh serves

```
nfltr ssh [user@]<target> [-- ssh args]
```

Tutorials: [SSH to a machine behind NAT](https://nfltr.xyz/docs/guides/ssh-behind-nat)

| Command | Description |
|---|---|
| `nfltr ssh add` | Save a machine to your SSH settings: plain ssh <name>, scp and rsync then reach it |
| `nfltr ssh ls` | List the saved names and the machine each one is for |
| `nfltr ssh rm` | Remove one saved name (and its address), and nothing else |

| Flag | Default | Description |
|---|---|---|
| `--address-file file` | — | read the target, an nf1... address, from this file (mode 0600 on Unix), or from stdin with - (not pipe's: its stdin is the session); an address is a secret, refused on the command line |
| `--cert-sha256 fingerprint` | — | accept only the relay certificate with this SHA-256 fingerprint; without it a pin saved by nfltr login --relay --cert-sha256 applies |
| `--direct` | — | move sessions to a direct path to the agent's machine when one can be punched, relayed when none works (organisation mode or an nf1... address; not when the agent's service is off): the agent learns this machine's public and LAN addresses and this one the agent's; --direct=off relayed only; without it the machine's org_direct (its config file), on when unset; an nf1... address served with no account runs on a direct path only, so with --direct=off, or when no direct path works, it exits 12 direct_required |
| `--exit-with-parent` | — | end the session and exit 8 when the process that started pipe exits |
| `--open-timeout duration` | `10s` | give up opening the session after this duration; an offline agent is waited for until then (exit 3, else 5); an nf1 address defaults to 60s unless --direct=off, the direct-path bound of an address served with no account (exit 12 at 55s) |
| `--org id` | — | the target is a machine of the organisation with this id (o-...), which granted this machine access (nfltr access grants names it); without it a target is always your own organisation's |
| `--plain` | — | open this session plain on purpose (the relay can read it), to a service that is not in organisation mode; without it an enrolled machine's session is end to end encrypted in organisation mode |
| `--server address` | `$NFLTR_SERVER, else nfltr.xyz:443` | relay address (host:port) |
| `--tls` | `true` | use TLS for the relay connection |
| `--tls-cert file` | — | client certificate file the relay's mTLS identity provider authenticates (with --tls-key), instead of this machine's certificate |
| `--tls-key file` | — | client key file for --tls-cert |
| `--token-file file` | — | read an identity provider's token (the relay's OIDC identity provider), never an nfltr key, from this file (mode 0600 on Unix; read again at each connection, so a token helper may rewrite it; default $NFLTR_TOKEN_FILE); it is the credential instead of this machine's certificate |

Example:

```bash
nfltr ssh admin@home/ssh
```

### `nfltr ssh add`

Save a machine to your SSH settings: plain ssh <name>, scp and rsync then reach it

```
nfltr ssh add <name> [user@]<machine>/<service> | nfltr ssh add <name> --address-file <file>|-
```

| Flag | Default | Description |
|---|---|---|
| `--address-file file` | — | save the nf1... address in this file (mode 0600), or the one given on stdin with -; an address is a secret, refused on the command line |
| `--org id` | — | the target is a machine of the organisation with this id (o-...), which granted this machine access (nfltr access grants names it); without it a target is always your own organisation's |

Example:

```bash
nfltr ssh add build-box build-box/ssh
```

### `nfltr ssh ls`

List the saved names and the machine each one is for

```
nfltr ssh ls
```

Example:

```bash
nfltr ssh ls
```

### `nfltr ssh rm`

Remove one saved name (and its address), and nothing else

```
nfltr ssh rm <name>
```

Example:

```bash
nfltr ssh rm build-box
```

## `nfltr cp`

Copy files and directories to a service nfltr serve --recv serves (organisation mode or an nf1... address; never plain)

```
nfltr cp <file|dir>... <target>
```

Tutorials: [Send files and messages](https://nfltr.xyz/docs/guides/send-files-and-messages)

| Flag | Default | Description |
|---|---|---|
| `--address` | — | with --link: print the link as its plain nf1... address, for a script |
| `--address-file file` | — | read the target, an nf1... address, from this file (mode 0600 on Unix), or from stdin with - (not pipe's: its stdin is the session); an address is a secret, refused on the command line |
| `--cert-sha256 fingerprint` | — | accept only the relay certificate with this SHA-256 fingerprint; without it a pin saved by nfltr login --relay --cert-sha256 applies |
| `--code` | — | end with a code for one device, good for 10 minutes, and the same as a link: the receiving machine shares what was sent (its inbox: nfltr inbox on --links) |
| `--direct` | — | move sessions to a direct path to the agent's machine when one can be punched, relayed when none works (organisation mode or an nf1... address; not when the agent's service is off): the agent learns this machine's public and LAN addresses and this one the agent's; --direct=off relayed only; without it the machine's org_direct (its config file), on when unset; an nf1... address served with no account runs on a direct path only, so with --direct=off, or when no direct path works, it exits 12 direct_required |
| `--exit-with-parent` | — | end the transfer and exit 8 when the process that started cp exits |
| `--link` | — | end with a link to what was sent, on stdout, that the receiving machine serves (its inbox: nfltr inbox on --links) |
| `--once` | — | with --link: a link for one device, the first that accepts it |
| `--open-timeout duration` | `10s` | give up opening the session after this duration; an offline agent is waited for until then (exit 3, else 5); an nf1 address defaults to 60s unless --direct=off, the direct-path bound of an address served with no account (exit 12 at 55s) |
| `--org id` | — | the target is a machine of the organisation with this id (o-...), which granted this machine access (nfltr access grants names it); without it a target is always your own organisation's |
| `--plain` | — | refused: what lands on disk must not be alterable by the relay |
| `--server address` | `$NFLTR_SERVER, else nfltr.xyz:443` | relay address (host:port) |
| `--tls` | `true` | use TLS for the relay connection |
| `--tls-cert file` | — | client certificate file the relay's mTLS identity provider authenticates (with --tls-key), instead of this machine's certificate |
| `--tls-key file` | — | client key file for --tls-cert |
| `--token-file file` | — | read an identity provider's token (the relay's OIDC identity provider), never an nfltr key, from this file (mode 0600 on Unix; read again at each connection, so a token helper may rewrite it; default $NFLTR_TOKEN_FILE); it is the credential instead of this machine's certificate |

Example:

```bash
nfltr cp report.pdf laptop/inbox
```

## `nfltr perf`

Measure the path to a perf service: direct or relayed, throughput, RTT, CPU per MB, relay bytes; --udp: datagram loss and RTT

```
nfltr perf [--udp] <target> [--time 10s] [--parallel N]
```

| Flag | Default | Description |
|---|---|---|
| `--address-file file` | — | read the target, an nf1... address, from this file (mode 0600 on Unix), or from stdin with - (not pipe's: its stdin is the session); an address is a secret, refused on the command line |
| `--cert-sha256 fingerprint` | — | accept only the relay certificate with this SHA-256 fingerprint; without it a pin saved by nfltr login --relay --cert-sha256 applies |
| `--direct` | — | move sessions to a direct path to the agent's machine when one can be punched, relayed when none works (organisation mode or an nf1... address; not when the agent's service is off): the agent learns this machine's public and LAN addresses and this one the agent's; --direct=off relayed only; without it the machine's org_direct (its config file), on when unset; an nf1... address served with no account runs on a direct path only, so with --direct=off, or when no direct path works, it exits 12 direct_required |
| `--json` | — | print the report as one JSON object |
| `--open-timeout duration` | `10s` | give up opening the session after this duration; an offline agent is waited for until then (exit 3, else 5); an nf1 address defaults to 60s unless --direct=off, the direct-path bound of an address served with no account (exit 12 at 55s) |
| `--org id` | — | the target is a machine of the organisation with this id (o-...), which granted this machine access (nfltr access grants names it); without it a target is always your own organisation's |
| `--parallel int` | `1` | upload on this many sessions at once (1-15) |
| `--plain` | — | open this session plain on purpose (the relay can read it), to a service that is not in organisation mode; without it an enrolled machine's session is end to end encrypted in organisation mode |
| `--rate int` | `50` | --udp: datagrams per second (1-10000) |
| `--relayed` | — | keep every session on the relay (--direct=off) |
| `--server address` | `$NFLTR_SERVER, else nfltr.xyz:443` | relay address (host:port) |
| `--size int` | `160` | --udp: bytes per datagram (16-65535) |
| `--time duration` | `10s` | upload for this duration (at most 60s) |
| `--tls` | `true` | use TLS for the relay connection |
| `--udp` | — | a udp perf sink: send datagrams for --time and report loss, reordering and the round trip |

Example:

```bash
nfltr perf web-1/perf
```

## `nfltr serve`

Serve a service of this machine: stdio (one session), a TCP or UDP target, the embedded SSH server, a command, a receiving directory or a perf sink

```
nfltr serve <service> [--forward host:port | --udp (--forward host:port | --perf) | --ssh | --exec -- argv | --recv DIR | --perf]
```

Tutorials: [SSH to a machine behind NAT](https://nfltr.xyz/docs/guides/ssh-behind-nat) · [Send files and messages](https://nfltr.xyz/docs/guides/send-files-and-messages)

| Flag | Default | Description |
|---|---|---|
| `--address` | — | serve it under a capability address (nf1...): reached with no account, end to end; printed once, kept for restarts |
| `--address-file file` | — | with --address or --show-address: write the address to this file (created or replaced mode 0600 at every start) instead of printing it; the client reads it with --address-file |
| `--agent name` | `this machine's name in its account, else one derived from the hostname` | agent name the service is under |
| `--authorized-keys file` | `~/.ssh/authorized_keys` | authorized_keys file of --ssh |
| `--browser-direct` | — | with --address: let browser visitors (the nfltr extension) open streams on WebRTC data channels to this machine, which shows them its addresses (off: the relay path only) |
| `--browser-stun host:port` | — | with --browser-direct: the STUN server host:port its answers name, so visitors behind NAT can reach this machine (default: the relay, which answers STUN on its own port) |
| `--direct mode` | — | direct paths for its organisation or --address sessions: mode on or off (unset: organisation mode takes the machine's org_direct, on unless its config file sets org_direct off; --address with an account: off; off hides this machine's addresses from its peers; --address with no account: off refused, its sessions are direct only) |
| `--e2ee` | — | organisation mode, end to end: admit the organisation's clients its access rules let use the service (nfltr access allow; needs this machine enrolled: nfltr join); default on where this machine is enrolled, --e2ee=false serves it plain |
| `--exec` | — | run the command after -- for each session (needs --e2ee or --address) |
| `--exit-with-parent` | — | stop and exit 8 when the process that started serve exits |
| `--forward host:port` | — | serve every session to this TCP host:port |
| `--max-sessions sessions` | — | refuse a session beyond this many open sessions (0: no limit; --exec: default 1) |
| `--new-address` | — | with --address: replace the service's address (the old one stops working); with --show-address: replace the stored one without serving (an nfltr up service's: restart nfltr up after) |
| `--once` | — | exit after the first session (--recv: the first transfer, on however many sessions) |
| `--perf` | — | serve a perf sink for nfltr perf |
| `--publish group` | — | also serve it by name as <group>/<service> under this organisation group (organisation mode; this machine's certificate must hold the group) |
| `--recv directory` | — | receive nfltr cp transfers into this directory (needs --e2ee or --address) |
| `--relay-cap size` | — | with --address: what the relay may carry a UTC day for this address's sessions (but those opened with your own account), a size (4GiB, 500MB; 0 refuses every one: a session starts relayed); past it they are refused (exit 4) until 00:00 UTC (default: the relay's, 4GiB unless its operator sets nf1.relay_cap) |
| `--replace` | — | take the agent over from the process serving it (that one exits 13); without it a second process of the agent is refused (exit 14) |
| `--server address` | `$NFLTR_SERVER, else nfltr.xyz:443` | relay gRPC address (host:port) |
| `--session-timeout duration` | — | close a session after this duration (0: none; --exec: default 60s, then the command is killed) |
| `--show-address` | — | print the service's address (--address) to stdout and exit (a shell's > file is readable by others under the usual umask: --address-file writes it owner-only) |
| `--ssh` | — | serve the embedded SSH server in organisation mode: a shell for a machine a rule names for this service (nfltr access allow <client> <machine>/<service>) or a key of --authorized-keys (needs this machine enrolled: nfltr join) |
| `--status endpoint` | — | serve GET /status (JSON: nfltr up's status document, with a udp service's flows and drops by reason) and GET /metrics on a local endpoint: 127.0.0.1:<port>, unix:<path> or pipe:<name> |
| `--tls` | `true` | use TLS for the relay connection |
| `--tls-cert file` | — | client certificate file the relay's mTLS identity provider authenticates (with --tls-key, instead of the machine certificate; the relay's CA from $NFLTR_TLS_CA_FILE) |
| `--tls-key file` | — | client key file for --tls-cert |
| `--token-file file` | — | read an identity provider's token (the relay's OIDC identity provider), never an nfltr key, from this file (mode 0600 on Unix; read again at each connection, so a token helper may rewrite it; default $NFLTR_TOKEN_FILE); it is the credential instead of this machine's certificate |
| `--udp` | — | a datagram service: --forward is a UDP host:port (clients: nfltr forward --udp) |

Example:

```bash
nfltr serve db --forward localhost:5432 --e2ee
```

## `nfltr inbox`

Receive files from your organisation's machines while nfltr up runs (off until nfltr inbox on), and list what arrived

```
nfltr inbox [on [--dir DIR | --store s3://BUCKET/PREFIX [--endpoint URL]] [--links] [--link-from bucket|machine] [--for-phones delete|copy|off [--phone-days N]] | off | send <item>... [<machine> | --once | --code | --link-from bucket|machine] | send --to <grant or name> <file>... | link [<name>] | pair [<name>] | grants | revoke <item or grant> [--rename]] [--json]
```

Tutorials: [Send files and messages](https://nfltr.xyz/docs/guides/send-files-and-messages)

| Command | Description |
|---|---|
| `nfltr inbox on` | Receive nfltr cp transfers into DIR (default ~/Downloads/nfltr), or into a bucket of S3 storage, as <machine>/inbox while nfltr up runs, end to end, from those the access rules allow; --links lets them ask for a link or a code to what they just sent; --link-from says whether a link to a file in the bucket comes straight from there or through this machine; --for-phones keeps what others send to your paired phone, locked, while Ferryit is closed there |
| `nfltr inbox off` | Stop receiving; what arrived stays, and so do links |
| `nfltr inbox send` | Send what arrived on to <machine>/inbox, as nfltr cp does: one item, several, or a file inside one (3/photo.jpg 5 7); with no machine, make one link to it all: through this machine (7 days, 20 downloads; --once: for one device), or for an item that is a file in a bucket straight from there (7 days, also with this machine off; --link-from chooses), or with --code a share code (10 minutes, one device: a phone, a browser); --to sends files of this machine to a paired device that lets it, and waits until Ferryit is open there |
| `nfltr inbox link` | Make a link that lets whoever has it send files here, with no account (in a browser, or nfltr-send send '<link>' <file>), and nothing else |
| `nfltr inbox pair` | Show a QR that lets the one device that reads it send files here, and nothing else; a phone with Ferryit asks its person whether this machine may send to it too |
| `nfltr inbox grants` | List who outside the organisation can send here: links and paired devices, their end, what they hold, and whether this machine can send to them too |
| `nfltr inbox revoke` | End the link and the code to an item (downloads under way are cut; a link straight from the bucket ends only with --rename, which renames the file there), or a grant to send here (a transfer under way ends, and nothing more is put in place; for a paired device this ends both directions) |

| Flag | Default | Description |
|---|---|---|
| `--json` | — | print the list as JSON |

### `nfltr inbox on`

Receive nfltr cp transfers into DIR (default ~/Downloads/nfltr), or into a bucket of S3 storage, as <machine>/inbox while nfltr up runs, end to end, from those the access rules allow; --links lets them ask for a link or a code to what they just sent; --link-from says whether a link to a file in the bucket comes straight from there or through this machine; --for-phones keeps what others send to your paired phone, locked, while Ferryit is closed there

```
nfltr inbox on [--dir DIR | --store s3://BUCKET/PREFIX [--endpoint URL]] [--links] [--link-from bucket|machine] [--for-phones delete|copy|off [--phone-days N]]
```

| Flag | Default | Description |
|---|---|---|
| `--dir directory` | — | the directory received files land in (default: the one it has or had last, else ~/Downloads/nfltr) |
| `--endpoint address` | — | with --store: the store's address, as https://s3.example.com (default: Amazon S3) |
| `--for-phones delete, copy or off` | — | while Ferryit is closed on a phone paired with this inbox, take what others send to it and keep it locked until the phone fetches it: delete, copy or off. delete: then it is deleted here; copy: then a copy that this computer can open stays, and senders are told; off: take nothing for phones (default: off; not given: as it was) |
| `--link-from bucket or machine` | — | where links to what is in a bucket come from: bucket or machine. bucket: straight from the bucket, also with this machine off; machine: through this machine, end to end encrypted, counted, and you can end them (default: the bucket, when others can reach it; not given: as it was) |
| `--links` | — | let who may send to the inbox ask for a link or a code to what they just sent (nfltr cp --link, --code); --links=false stops it; not given: as it was |
| `--phone-days days` | — | with --for-phones: delete what no phone fetched after this many days, 1 to 90 (default: as it was, else 30) |
| `--store s3://BUCKET/PREFIX` | — | keep received files in this bucket, s3://BUCKET/PREFIX, in place of a directory (its keys: the environment, ~/.aws/credentials, or this machine's role) |

Example:

```bash
nfltr inbox on
```

### `nfltr inbox off`

Stop receiving; what arrived stays, and so do links

```
nfltr inbox off
```

Example:

```bash
nfltr inbox off
```

### `nfltr inbox send`

Send what arrived on to <machine>/inbox, as nfltr cp does: one item, several, or a file inside one (3/photo.jpg 5 7); with no machine, make one link to it all: through this machine (7 days, 20 downloads; --once: for one device), or for an item that is a file in a bucket straight from there (7 days, also with this machine off; --link-from chooses), or with --code a share code (10 minutes, one device: a phone, a browser); --to sends files of this machine to a paired device that lets it, and waits until Ferryit is open there

```
nfltr inbox send <item>... [<machine> | --once | --code | --link-from bucket|machine] | --to <grant or name> <file>...
```

Example:

```bash
nfltr inbox send 3 laptop
```

### `nfltr inbox link`

Make a link that lets whoever has it send files here, with no account (in a browser, or nfltr-send send '<link>' <file>), and nothing else

```
nfltr inbox link [<name>] [--address] [--days N] [--max-transfer SIZE] [--space SIZE] [--senders N] [--relay-day SIZE]
```

| Flag | Default | Description |
|---|---|---|
| `--address` | — | print the bare address (nf1...) instead of the https link, for scripts |
| `--days days` | `30` | how many days it is good for |
| `--max-transfer size` | `50 GiB` | the most one transfer brings, a size |
| `--relay-day size` | `4.0 GiB` | the most that comes through the relay in a day (UTC), a size; 0: direct paths only |
| `--senders number` | `2` | the most transfers at once, a number |
| `--space size` | `100 GiB` | the most that lies in the inbox from it at once, a size; taking files out makes room |

Example:

```bash
nfltr inbox link Support
```

### `nfltr inbox pair`

Show a QR that lets the one device that reads it send files here, and nothing else; a phone with Ferryit asks its person whether this machine may send to it too

```
nfltr inbox pair [<name>] [--days N] [--max-transfer SIZE] [--space SIZE] [--senders N] [--relay-day SIZE]
```

| Flag | Default | Description |
|---|---|---|
| `--days days` | `365` | how many days it is good for |
| `--max-transfer size` | `50 GiB` | the most one transfer brings, a size |
| `--relay-day size` | `4.0 GiB` | the most that comes through the relay in a day (UTC), a size; 0: direct paths only |
| `--senders number` | `2` | the most transfers at once, a number |
| `--space size` | `100 GiB` | the most that lies in the inbox from it at once, a size; taking files out makes room |

Example:

```bash
nfltr inbox pair
```

### `nfltr inbox grants`

List who outside the organisation can send here: links and paired devices, their end, what they hold, and whether this machine can send to them too

```
nfltr inbox grants [--json]
```

| Flag | Default | Description |
|---|---|---|
| `--json` | — | print the grants as JSON |

Example:

```bash
nfltr inbox grants
```

### `nfltr inbox revoke`

End the link and the code to an item (downloads under way are cut; a link straight from the bucket ends only with --rename, which renames the file there), or a grant to send here (a transfer under way ends, and nothing more is put in place; for a paired device this ends both directions)

```
nfltr inbox revoke <item or grant> [--rename]
```

Example:

```bash
nfltr inbox revoke 3
```

## `nfltr send`

Share files with one device that has no account: it runs nfltr receive with the code, or scans the QR

```
nfltr send <file|dir>... [--qr] [--relay HOST] [--relay-only]
```

Tutorials: [Send files and messages](https://nfltr.xyz/docs/guides/send-files-and-messages)

| Flag | Default | Description |
|---|---|---|
| `--qr` | — | draw the QR of the share link also when stdout is not a terminal |
| `--relay host` | — | the relay host whose share mailbox carries the session (default: one from the signed relay list; a relay on no list makes a code ending in 99, received with --relay) |
| `--relay-only` | — | keep the share on the relay: no direct connection, so the other side never sees this machine's IP address |

Example:

```bash
nfltr send report.pdf
```

## `nfltr receive`

Receive what nfltr send on another device shares, by its code or link, after Accept

```
nfltr receive [<code|link>] [--to DIR] [--yes] [--relay HOST] [--relay-only]
```

Tutorials: [Send files and messages](https://nfltr.xyz/docs/guides/send-files-and-messages)

| Flag | Default | Description |
|---|---|---|
| `--relay host` | — | claim at this relay host; a listed relay claims a code of another listed relay through itself (it carries the share there; a relay that does not: claimed at the code's relay). A code ending in 99 (the sender's relay on no list) needs it. Default: the relay the code names in the signed relay list |
| `--relay-only` | — | keep the share on the relay: no direct connection, so the other side never sees this machine's IP address |
| `--to directory` | `.` | the directory the files land in |
| `--yes` | — | accept the offer without asking (needed without a terminal) |

Example:

```bash
nfltr receive 22503-memory-toast-beyond --to ~/Downloads
```

## `nfltr services`

The services this machine may reach, by the name a client dials (<where>/<service>) and its local name, with their instances and health

```
nfltr services [--watch] [--json] [<name>]
```

Tutorials: [Organisations](https://nfltr.xyz/docs/guides/organisations)

| Flag | Default | Description |
|---|---|---|
| `--json` | — | JSON: the listing as an array; with --watch, one change per line |
| `--server address` | `$NFLTR_SERVER, else nfltr.xyz:443` | relay address (host:port) |
| `--tls` | `true` | use TLS for the relay connection |
| `--watch` | — | after the listing, print each change until interrupted |

Example:

```bash
nfltr services db/pg
```

## `nfltr daemon`

Run nfltr up in the background (launchd or systemd), now and at every boot, so the machine keeps its certificates with no terminal open

```
nfltr daemon install|uninstall|status [--system] [-c FILE]
```

Tutorials: [Getting started](https://nfltr.xyz/docs/guides/00-getting-started) · [Organisations](https://nfltr.xyz/docs/guides/organisations)

| Command | Description |
|---|---|
| `nfltr daemon install` | Run nfltr up -c FILE (default: an empty daemon.yaml) as this machine's service, now and at every boot |
| `nfltr daemon uninstall` | Stop the service and remove its job file |
| `nfltr daemon status` | Whether the service is installed and running (exit 0 running, 3 not running, 4 not installed) |

### `nfltr daemon install`

Run nfltr up -c FILE (default: an empty daemon.yaml) as this machine's service, now and at every boot

```
nfltr daemon install [--system] [-c FILE]
```

| Flag | Default | Description |
|---|---|---|
| `--c file` | — | the up file the service runs (default: daemon.yaml in nfltr's config directory, written empty) |
| `--system` | — | the machine's system job (root, run as the sudo user), not this user's |

Example:

```bash
nfltr daemon install
```

### `nfltr daemon uninstall`

Stop the service and remove its job file

```
nfltr daemon uninstall [--system]
```

| Flag | Default | Description |
|---|---|---|
| `--system` | — | the machine's system job (root, run as the sudo user), not this user's |

Example:

```bash
nfltr daemon uninstall
```

### `nfltr daemon status`

Whether the service is installed and running (exit 0 running, 3 not running, 4 not installed)

```
nfltr daemon status [--system]
```

| Flag | Default | Description |
|---|---|---|
| `--system` | — | the machine's system job (root, run as the sudo user), not this user's |

Example:

```bash
nfltr daemon status
```

## `nfltr up`

Run several http and tcp services from one config file in one process

```
nfltr up [-c nfltr.yaml] [flags]
```

Tutorials: [Share a local app](https://nfltr.xyz/docs/guides/share-local-app)

| Flag | Default | Description |
|---|---|---|
| `--c file` | `nfltr.yaml` | services config file |
| `--config file` | `nfltr.yaml` | services config file (same as -c) |
| `--drain long` | `5s` | at shutdown, let open connect: sessions and the open sessions of published services run this long before closing them (services leave the relay at once) |
| `--exit-with-parent` | — | stop everything and exit 8 when the process that started nfltr up exits |
| `--http-addr address` | — | HTTP address of the relay for share URLs and connect: sessions |
| `--log-format string` | `text` | connect: events on stderr: text or json (one JSON object per line, as nfltr pipe) |
| `--open-timeout long` | `10s` | a connect: session that has not opened after this long fails (code unreachable); an offline agent is waited for until then (code not_found); an nf1 mapping defaults to 60s unless direct: off, the direct-path bound of an address served with no account (direct_required at 55s) |
| `--replace` | — | take the agents over from the process serving them on this machine (that one exits 13); without it a second process of an agent is refused (exit 14) |
| `--server address` | `$NFLTR_SERVER, else nfltr.xyz:443` | relay gRPC address (host:port) for every service |
| `--token-file file` | — | read an identity provider's token (the relay's OIDC identity provider), never an nfltr key, from this file (mode 0600 on Unix; read again at each connection, so a token helper may rewrite it; default $NFLTR_TOKEN_FILE); it is the credential instead of this machine's certificate |

Example:

```bash
nfltr up
```

## `nfltr login`

Sign this machine in with your browser, or with a code or an OIDC token (once: it stays signed in by itself); --relay: use your own relay (beta)

```
nfltr login [--no-browser] [--machine name] [--no-org] | --code-file F | --oidc-token F | --relay host:port|hosted ...
```

Tutorials: [Getting started](https://nfltr.xyz/docs/guides/00-getting-started)

| Flag | Default | Description |
|---|---|---|
| `--cert-sha256 fingerprint` | — | with --relay: SHA-256 fingerprint of the relay's self-signed certificate (nfltr relay serve prints it); omit for a CA-issued certificate |
| `--code-file file` | — | enrol this machine instead, with the enrolment code the dashboard's Add machine shows, from file (- reads stdin; never the command line, which other users of this machine can read) |
| `--join file` | — | sign in and join the organisation of the code (nfltr machines add) or invite you were sent, from file (- reads stdin): this login makes no organisation of one; an invite naming a relay you run without a code takes that relay's code with --code-file |
| `--json` | — | for a program: each step of the browser sign-in as a JSON object a line on stdout, until stdin ends; makes no organisation (nfltr org init --json does) |
| `--machine string` | — | this machine's name in the account (lower-case letters, digits, '-'; default: one the relay makes, renamed with nfltr machines rename; with --relay and a relay's --code-file: asked at a terminal, the host name offered, else the code's); dial its services as <machine>/<service> |
| `--no-browser` | — | print the sign-in URL instead of opening a browser (headless or remote shells) |
| `--no-org` | — | make no organisation on this machine's first login (CI, automation; nfltr org init makes one later) |
| `--oidc-token file` | — | enrol this machine (a CI job, a cloud VM) with its OIDC token from file (- reads stdin) |
| `--proxy-url url` | — | with --relay: the relay's HTTPS url (nfltr relay serve prints it) |
| `--relay host:port` | — | use your own relay (beta): its gRPC host:port, with --proxy-url and, for a self-signed certificate, --cert-sha256; with --code-file this machine enrols there; hosted goes back to nfltr.xyz |
| `--replace` | — | enrol although this machine holds a good certificate: a new machine replaces it here (revoke the old one with nfltr machines revoke) |
| `--timeout duration` | `10m0s` | how long to wait for the browser sign-in |

Example:

```bash
nfltr login --no-browser
```

## `nfltr logout`

Leave the account: an admin machine revokes itself (not the account's last admin machine), then this machine's nfltr service is stopped and its certificate, key and organisation membership are removed, each path named; any other machine stays enrolled until an admin revokes it. On the computer that runs your organisation it asks first (--yes: answered), stops the organisation and keeps it and its keys here; nfltr login goes on with it

```
nfltr logout [--yes]
```

Example:

```bash
nfltr logout
```

## `nfltr machines`

Add, list, rename and revoke the account's machines

```
nfltr machines [add|codes|cancel|list|move|rename|revoke] ...
```

| Command | Description |
|---|---|
| `nfltr machines add` | On a machine of the organisation: one code for a new machine (nfltr join there): that one name, one machine, 15 minutes, and no power unless --may names one (a laptop or phone of yours: --may manage-own lets it revoke your other machines) |
| `nfltr machines codes` | List the organisation's open codes: id, maker, what each gives, machines left, end |
| `nfltr machines cancel` | End a code by its id (machines codes shows it) so no further machine joins with it |
| `nfltr machines joined` | Whether a machine of that name joined the organisation (exit 0), not yet (3) or was removed (4) |
| `nfltr machines list` | List the account's machines: name, id, group |
| `nfltr machines move` | On the root's machine: put a machine of the organisation into these groups and no others; it renews into them by itself |
| `nfltr machines rename` | Give a machine a new name (its id, agents and open sessions stay) |
| `nfltr machines revoke` | Revoke a machine: its sessions are cut and its key refused |

### `nfltr machines add`

On a machine of the organisation: one code for a new machine (nfltr join there): that one name, one machine, 15 minutes, and no power unless --may names one (a laptop or phone of yours: --may manage-own lets it revoke your other machines)

```
nfltr machines add <name> [--group <groups>] [--may <powers>] [--uses <n>] [--ttl <time>] [--yes]
```

Example:

```bash
nfltr machines add work-laptop
```

### `nfltr machines codes`

List the organisation's open codes: id, maker, what each gives, machines left, end

```
nfltr machines codes [--json]
```

Example:

```bash
nfltr machines codes
```

### `nfltr machines cancel`

End a code by its id (machines codes shows it) so no further machine joins with it

```
nfltr machines cancel <code id>
```

Example:

```bash
nfltr machines cancel 0123abcd4567
```

### `nfltr machines joined`

Whether a machine of that name joined the organisation (exit 0), not yet (3) or was removed (4)

```
nfltr machines joined <name>
```

Example:

```bash
nfltr machines joined work-laptop
```

### `nfltr machines list`

List the account's machines: name, id, group

```
nfltr machines list [--json]
```

Example:

```bash
nfltr machines list
```

### `nfltr machines move`

On the root's machine: put a machine of the organisation into these groups and no others; it renews into them by itself

```
nfltr machines move <name> --group <groups>
```

Example:

```bash
nfltr machines move build-01 --group ci
```

### `nfltr machines rename`

Give a machine a new name (its id, agents and open sessions stay)

```
nfltr machines rename <machine> <new name>
```

Example:

```bash
nfltr machines rename box1 build-01
```

### `nfltr machines revoke`

Revoke a machine: its sessions are cut and its key refused

```
nfltr machines revoke <machine>
```

Example:

```bash
nfltr machines revoke build-01
```

## `nfltr org`

Your organisation's root of trust: make it, keep its issuer alive, move it, see it, and wire it to your IdP and audit sink

```
nfltr org init|issuer renew|issuer sign|rotate|recovery-key|partner|status|move|sso|audit-sink|export|diff|apply ...
```

Tutorials: [Organisations](https://nfltr.xyz/docs/guides/organisations)

| Command | Description |
|---|---|
| `nfltr org init` | Make the organisation: its root (on a Mac with a Secure Enclave a key in it, approved with Touch ID; elsewhere a passphrase-encrypted file), the recovery key (~/nfltr-recovery/nfltr-recovery.key, 0600) and the group all |
| `nfltr org issuer` | Certify the issuer for 30 more days and checkpoint its log (the passphrase) |
| `nfltr org rotate` | Move to a new root, certified by both recovery keys (one, in an organisation made before v2.1.146) |
| `nfltr org recovery-key` | Replace a lost or stolen recovery key: the root and the recovery key in --keep sign it |
| `nfltr org partner` | On a machine that works with another organisation: take the record of that organisation's root rotation from the file its owner sent (nfltr org rotate writes it), with no relay |
| `nfltr org audit-sink` | Where the issuer exports the sessions' audit records, as JSON lines |
| `nfltr org status` | The issuer's certificate, its log verified, the CRL's next update and whether a process serves it (exit 1 when not, or when the log does not verify) |
| `nfltr org move` | Move the issuer to another machine: receive there, send here, finish here once it serves |
| `nfltr org export` | The organisation as one YAML file, to keep in git: people, groups, access rules, approvers and the machine limit, as signed now |
| `nfltr org diff` | How a file differs from the organisation, in words (exit 0: the same, 1: different, 2: not read); --check reads the file alone, for CI |
| `nfltr org apply` | Make the organisation what a file says: shows the changes, asks once at the terminal, signs them under one approval |
| `nfltr org sso` | On the issuer's machine: the IdP people you invite sign in at (nfltr people invite) |

### `nfltr org init`

Make the organisation: its root (on a Mac with a Secure Enclave a key in it, approved with Touch ID; elsewhere a passphrase-encrypted file), the recovery key (~/nfltr-recovery/nfltr-recovery.key, 0600) and the group all

```
nfltr org init [--groups <g,g>] [--recovery-out <file>] [--root file|secure-enclave]
```

| Flag | Default | Description |
|---|---|---|
| `--groups groups` | `all` | the groups the organisation's machines may be in, comma separated |
| `--json` | — | for a program: each step and question as a JSON object a line on stdout, the answers so on stdin |
| `--key-label label` | `org` | the root's label: the file root-<label>.enclave (the Secure Enclave key's reference) or root-<label>.key |
| `--recovery-out FILE` | `~/nfltr-recovery/nfltr-recovery.key` | write the recovery key to FILE (0600; move it offline: with FILE.2 it replaces the root) |
| `--root kind` | — | the root primary's kind: secure-enclave (a Mac's Secure Enclave, Touch ID per signature: the default where there is one) or file (a passphrase-encrypted file: the default elsewhere) |

Example:

```bash
nfltr org init
```

### `nfltr org issuer`

Certify the issuer for 30 more days and checkpoint its log (the passphrase)

```
nfltr org issuer renew [--groups <g,g>]
```

Example:

```bash
nfltr org issuer renew
```

### `nfltr org rotate`

Move to a new root, certified by both recovery keys (one, in an organisation made before v2.1.146)

```
nfltr org rotate --recovery-key-file <file|-> [--recovery-key-file <file>] [--root file|secure-enclave]
```

| Flag | Default | Description |
|---|---|---|
| `--key-label label` | — | the new root's label (default: the current one with the date) |
| `--recovery-key-file FILE` | — | a recovery key's FILE, - for stdin (required; give it twice, for both recovery keys: FILE's other half, FILE.2, is found by itself) |
| `--root kind` | — | the root primary's kind: secure-enclave (a Mac's Secure Enclave, Touch ID per signature: the default where there is one) or file (a passphrase-encrypted file: the default elsewhere) |
| `--yes` | — | with both keys in an organisation made before v2.1.146: do not ask whether two keys replace its root from now on (scripts) |

Example:

```bash
nfltr org rotate --recovery-key-file recovery.key --recovery-key-file recovery.key.2
```

### `nfltr org recovery-key`

Replace a lost or stolen recovery key: the root and the recovery key in --keep sign it

```
nfltr org recovery-key --keep <file|-> [--recovery-out <file>] [--yes]
```

| Flag | Default | Description |
|---|---|---|
| `--keep FILE` | — | the recovery key FILE you still trust, - for stdin (required): the other one is replaced |
| `--recovery-out FILE` | — | write the new recovery key to FILE (0600; default: where nfltr org init writes it, ~/nfltr-recovery/nfltr-recovery.key, or ~/nfltr-recovery/nfltr-recovery.key.2 for the second) |
| `--yes` | — | do not ask on the terminal (scripts) |

Example:

```bash
nfltr org recovery-key --keep /Volumes/USB/recovery.key
```

### `nfltr org partner`

On a machine that works with another organisation: take the record of that organisation's root rotation from the file its owner sent (nfltr org rotate writes it), with no relay

```
nfltr org partner <file|-> [--yes]
```

| Flag | Default | Description |
|---|---|---|
| `--yes` | — | replace the member log this machine follows for the organisation without asking on the terminal (scripts) |

Example:

```bash
nfltr org partner rotation.json
```

### `nfltr org audit-sink`

Where the issuer exports the sessions' audit records, as JSON lines

```
nfltr org audit-sink [set <file|https-url> | off]
```

Example:

```bash
nfltr org audit-sink set /var/log/nfltr-sessions.ndjson
```

### `nfltr org status`

The issuer's certificate, its log verified, the CRL's next update and whether a process serves it (exit 1 when not, or when the log does not verify)

```
nfltr org status
```

| Flag | Default | Description |
|---|---|---|
| `--json` | — | print the organisation's id as JSON ({"id": ...}): what a vendor's engineer passes to nfltr access request --org; on a member machine also the organisation status the relay holds (rules_status_*) |

Example:

```bash
nfltr org status
```

### `nfltr org move`

Move the issuer to another machine: receive there, send here, finish here once it serves

```
nfltr org move receive --root <fp> [--from <file>] | send --to <receive key> [--out <file>] [--restored [--crl <file>]...] | finish
```

Example:

```bash
nfltr org move receive --root sha256:...
```

### `nfltr org export`

The organisation as one YAML file, to keep in git: people, groups, access rules, approvers and the machine limit, as signed now

```
nfltr org export > <file>
```

Example:

```bash
nfltr org export > organisation.yaml
```

### `nfltr org diff`

How a file differs from the organisation, in words (exit 0: the same, 1: different, 2: not read); --check reads the file alone, for CI

```
nfltr org diff [--check] <file>
```

| Flag | Default | Description |
|---|---|---|
| `--check` | — | read FILE alone, for CI: is it well formed (exit 0) or not (2); no organisation, no relay, no key |

Example:

```bash
nfltr org diff organisation.yaml
```

### `nfltr org apply`

Make the organisation what a file says: shows the changes, asks once at the terminal, signs them under one approval

```
nfltr org apply [--prune] [--sign-in <rule>] <file>
```

| Flag | Default | Description |
|---|---|---|
| `--prune` | — | also remove the people, invites, rules and approvers that FILE leaves out, once you type what goes |
| `--sign-in rule` | — | the sign-in rule that the people it invites sign in by (nfltr org sso list; default the only one) |

Example:

```bash
nfltr org apply organisation.yaml
```

### `nfltr org sso`

On the issuer's machine: the IdP people you invite sign in at (nfltr people invite)

```
nfltr org sso add --id <id> --issuer <url> --client-id <id> --groups <g,g> | list | pin <id> | remove <id>
```

Example:

```bash
nfltr org sso add --id google --issuer https://accounts.google.com --client-id 1234.apps.googleusercontent.com --groups staff
```

## `nfltr people`

Who is in your organisation: invite, list, change a role, limit machines, leave, remove (a person or an open invite)

```
nfltr people invite|list|set|limit|leave|remove ...
```

Tutorials: [Organisations](https://nfltr.xyz/docs/guides/organisations)

| Command | Description |
|---|---|
| `nfltr people invite` | On the root's machine: a single-use invite for a new person, valid 7 days, with --allow their access rule too (one passphrase) |
| `nfltr people list` | People, their roles and machines, and open invites |
| `nfltr people set` | On the root's machine: change a person's role |
| `nfltr people limit` | On the root's machine: how many machines each member may have (0: no limit) |
| `nfltr people leave` | On your own machine: leave the organisation, with every machine of yours |
| `nfltr people remove` | On the root's machine: remove a person and revoke every machine of theirs, or void their open invite |

### `nfltr people invite`

On the root's machine: a single-use invite for a new person, valid 7 days, with --allow their access rule too (one passphrase)

```
nfltr people invite <email> [--admin] [--sign-in <rule>|<url> [--client-id <id>] [--group <g>]] [--allow <machine>/<service>] [--out <file>]
```

| Flag | Default | Description |
|---|---|---|
| `--admin` | — | invite an admin (who may invite and remove members); default a member |
| `--allow MACHINE/SERVICE` | — | also let the person use MACHINE/SERVICE (or GROUP/SERVICE): the rule nfltr access allow EMAIL MACHINE/SERVICE signs, signed with the invite under one passphrase |
| `--client-id id` | — | a new rule's nfltr app client id at the IdP (--sign-in URL) |
| `--group groups` | `all` | a new rule's groups, comma separated: the groups the person's machines join (--sign-in URL) |
| `--out FILE` | — | write the invite to FILE (0600) instead of printing it |
| `--sign-in rule` | — | the sign-in rule the person signs in by (nfltr org sso list; default the only one), or your IdP's issuer URL: its rule, added when there is none (with --client-id and --group) |

Example:

```bash
nfltr people invite ana@example.com
```

### `nfltr people list`

People, their roles and machines, and open invites

```
nfltr people list [--json]
```

| Flag | Default | Description |
|---|---|---|
| `--json` | — | print the roster as JSON |

Example:

```bash
nfltr people list
```

### `nfltr people set`

On the root's machine: change a person's role

```
nfltr people set <email> admin|member
```

Example:

```bash
nfltr people set ana@example.com admin
```

### `nfltr people limit`

On the root's machine: how many machines each member may have (0: no limit)

```
nfltr people limit <machines>
```

Example:

```bash
nfltr people limit 3
```

### `nfltr people leave`

On your own machine: leave the organisation, with every machine of yours

```
nfltr people leave [--yes]
```

| Flag | Default | Description |
|---|---|---|
| `--yes` | — | leave without asking (scripts) |

Example:

```bash
nfltr people leave
```

### `nfltr people remove`

On the root's machine: remove a person and revoke every machine of theirs, or void their open invite

```
nfltr people remove <email>
```

Example:

```bash
nfltr people remove ana@example.com
```

## `nfltr join`

Join your organisation with the code (nfltr machines add) or the invite you were sent

```
nfltr join [--code-file FILE|-] | nfltr join <relay link>
```

Tutorials: [Organisations](https://nfltr.xyz/docs/guides/organisations)

| Flag | Default | Description |
|---|---|---|
| `--code-file FILE` | — | read the code (nfltr machines add's) or the invite from FILE, - for stdin (default: a prompt on the terminal) |
| `--invite-file string` | — | the same as --code-file |
| `--machine name` | — | this machine's name: at the relay, for a relay's code (nfltr-relay machines code; default: asked at a terminal, the host name offered, else the code's name); in the organisation, for a code made for several names (nfltr machines add 'NAME*'; default: its name at the relay) |
| `--replace-org` | — | replace this machine's organisation of one (nfltr login made it; no other member, code, invite or grant) without asking: for a join with no terminal |
| `--wait duration` | `2m0s` | how long to wait for the organisation's issuer to answer an invite |

Example:

```bash
nfltr join
```

## `nfltr access`

Your organisation's access rules: who may use which service, signed by the root

```
nfltr access list|allow|remove|approvers|pass|take|request|grants|approve|deny|revoke ...
```

Tutorials: [Organisations](https://nfltr.xyz/docs/guides/organisations)

| Command | Description |
|---|---|
| `nfltr access list` | The access rules; on a member's machine, what it may use |
| `nfltr access allow` | On the root's machine: let a group, machine or person use a service, and pass it on (one passphrase) |
| `nfltr access remove` | On the root's machine: drop a rule |
| `nfltr access approvers` | On the root's machine: who approves grants of a service |
| `nfltr access invite` | On the root's machine: a signed code a vendor's engineer requests a service with |
| `nfltr access pass` | Let a colleague's machine, or one command, use for a while what you may use, where the rule lets you |
| `nfltr access key` | Print this machine's key for somebody of another organisation who lets you in, and the code they ask for by phone |
| `nfltr access take` | Use what a colleague passed on: the line nfltr access pass printed on their machine |
| `nfltr access request` | Ask for time-limited access to a service |
| `nfltr access grants` | Open requests and grants in force; this machine presents its own |
| `nfltr access approve` | On an approver's machine: grant a request; on the root's machine also the dashboard's wishes (revoke, renew, move, people), listed with no id |
| `nfltr access deny` | On an approver's machine: refuse a request (final); on the root's machine, decline a dashboard wish |
| `nfltr access revoke` | End a pass you gave, or a grant: its sessions end too |
| `nfltr access log` | On the issuer's machine: every session's audit record, and what is lost or altered (exit 1) |

### `nfltr access list`

The access rules; on a member's machine, what it may use

```
nfltr access list [--json]
```

| Flag | Default | Description |
|---|---|---|
| `--json` | — | print the policy as JSON |

Example:

```bash
nfltr access list
```

### `nfltr access allow`

On the root's machine: let a group, machine or person use a service, and pass it on (one passphrase)

```
nfltr access allow <who> <where>/<service> [--pass-on <times> [--outside]]
```

| Flag | Default | Description |
|---|---|---|
| `--outside` | — | with --pass-on: to people of other organisations too (a vendor's engineer); --outside=false ends that |
| `--pass-on times` | — | how many times the access may be passed on, one person to the next (nfltr access pass; 0 to 3): 1 lets WHO pass it on, and nobody after them; given again for a rule there is, it changes that |
| `--wait duration` | `2m0s` | how long to wait for the issuer (nfltr up) to take the rules |

Example:

```bash
nfltr access allow ops db/pg
```

### `nfltr access remove`

On the root's machine: drop a rule

```
nfltr access remove <who> <where>/<service>
```

| Flag | Default | Description |
|---|---|---|
| `--wait duration` | `2m0s` | how long to wait for the issuer (nfltr up) to take the rules |
| `--yes` | — | remove the rule that lets every machine use every service (all all/*) without asking on the terminal (scripts) |

Example:

```bash
nfltr access remove ops db/pg
```

### `nfltr access approvers`

On the root's machine: who approves grants of a service

```
nfltr access approvers <where>/<service> [person...]
```

| Flag | Default | Description |
|---|---|---|
| `--enrol person` | — | enrol a passkey of this person: prints the link they open on their phone |
| `--lost` | — | with --remove-key: the phone is lost; the computers only it paired lose access at once |
| `--origin URL` | — | with --enrol: the https URL of the approvals page your organisation serves |
| `--remove-key KEYID` | — | remove the passkey with this KEYID (with --lost or --replaced) |
| `--replaced` | — | with --remove-key: a new phone took over; refused while a computer only the old key paired is not re-signed |
| `--scope WHERE/SERVICE` | — | with --enrol: a WHERE/SERVICE the key may answer for (repeat for more; none: the one service the person approves) |
| `--wait duration` | `2m0s` | how long to wait for the issuer (nfltr up) to take the policy |
| `--yes` | — | with --remove-key --lost: end the computers it lists without asking on the terminal (scripts) |

Example:

```bash
nfltr access approvers web-1/pg alice@example.com
```

### `nfltr access invite`

On the root's machine: a signed code a vendor's engineer requests a service with

```
nfltr access invite <machine>/<service> [--for <duration>] [--approver <person>]
```

| Flag | Default | Description |
|---|---|---|
| `--approver person` | — | the person who approves the vendor's requests (default: the owner) |
| `--for duration` | `24h0m0s` | how long the invite can be used, as 24h or 1w (at most 720h) |
| `--wait duration` | `2m0s` | how long to wait for the issuer (nfltr up) to take the rules |

Example:

```bash
nfltr access invite web-1/pg --for 48h
```

### `nfltr access pass`

Let a colleague's machine, or one command, use for a while what you may use, where the rule lets you

```
nfltr access pass <machine>/<service> <to> [--for <duration> | --until <time>] [--more <times>] | pass <machine>/<service> [--for <duration>] -- <command>...
```

| Flag | Default | Description |
|---|---|---|
| `--code code` | — | with another organisation's key: the code its person read to you by phone, in place of the question on the terminal |
| `--for duration` | `2h, or less when your own access ends before; at most 168h, for a command 24h` | how long it lasts, as 4h or 2d |
| `--more times` | — | how many more times its holder may pass it on |
| `--name name` | — | with a command: its name in the audit (default: the command's own) |
| `--org ID` | — | pass on access that another organisation, ID, passed to this machine: TO is a colleague of your own organisation |
| `--until string` | — | or until when, in this machine's time: 18:00, fri (18:00 that day), 2026-01-31, '2026-01-31 09:00' or RFC 3339 |
| `--wait duration` | `2m0s` | with another organisation's key: how long to wait for your issuer (nfltr up) to list the pass |

Example:

```bash
nfltr access pass db-1/pg ben-laptop --until fri
```

### `nfltr access key`

Print this machine's key for somebody of another organisation who lets you in, and the code they ask for by phone

```
nfltr access key
```

Example:

```bash
nfltr access key
```

### `nfltr access take`

Use what a colleague passed on: the line nfltr access pass printed on their machine

```
nfltr access take <line>
```

Example:

```bash
nfltr access take nfltr-pass1.eyJ...
```

### `nfltr access request`

Ask for time-limited access to a service

```
nfltr access request <where>/<service> --for <duration> [--reason <text>]
```

| Flag | Default | Description |
|---|---|---|
| `--for duration` | `1h0m0s` | how long the access lasts once approved, as 4h or 2d (at most 168h; at most a day when approved on a machine, as another organisation's always is) |
| `--group string` | — | with --org: ask for this organisation's group GROUP, which this machine is in, instead of its person (its members then use the grant) |
| `--org string` | — | a customer's organisation id (its owner's nfltr org status --json): ask its approvers for its machine WHERE, as a vendor's engineer |
| `--qr string` | — | the text of the QR an approver's phone shows (connect by QR): ask that approver, in this organisation; a QR works once, 15 minutes |
| `--reason string` | — | why, for the approver (a ticket, an incident) |
| `--wait duration` | `2m0s` | how long to wait for the issuer (nfltr up) to answer |

Example:

```bash
nfltr access request web-1/pg --for 4h --reason INC-1234
```

### `nfltr access grants`

Open requests and grants in force; this machine presents its own

```
nfltr access grants [--json]
```

| Flag | Default | Description |
|---|---|---|
| `--json` | — | print the open requests and the grants as JSON |

Example:

```bash
nfltr access grants
```

### `nfltr access approve`

On an approver's machine: grant a request; on the root's machine also the dashboard's wishes (revoke, renew, move, people), listed with no id

```
nfltr access approve [<request> | <wish>]
```

| Flag | Default | Description |
|---|---|---|
| `--vendor-name name` | — | your name for the other organisation a request comes from: kept on this machine and shown first on its later requests and grants |
| `--wait duration` | `2m0s` | how long to wait for the issuer (nfltr up) to answer |
| `--yes` | — | approve without asking on the terminal (scripts) |

Example:

```bash
nfltr access approve <request id>
```

### `nfltr access deny`

On an approver's machine: refuse a request (final); on the root's machine, decline a dashboard wish

```
nfltr access deny <request> | <wish>
```

| Flag | Default | Description |
|---|---|---|
| `--wait duration` | `2m0s` | how long to wait for the issuer (nfltr up) to answer |

Example:

```bash
nfltr access deny <request id>
```

### `nfltr access revoke`

End a pass you gave, or a grant: its sessions end too

```
nfltr access revoke <pass> | <grant>
```

| Flag | Default | Description |
|---|---|---|
| `--wait duration` | `2m0s` | how long to wait for the issuer (nfltr up) to answer |

Example:

```bash
nfltr access revoke <grant serial>
```

### `nfltr access log`

On the issuer's machine: every session's audit record, and what is lost or altered (exit 1)

```
nfltr access log [--service <s>] [--person <p>] [--machine <m>] [--since <t>] [--until <t>] [--json]
```

| Flag | Default | Description |
|---|---|---|
| `--json` | — | print the sessions and the findings as JSON |
| `--machine string` | — | only sessions served by, or opened from, this machine |
| `--person string` | — | only sessions of this person (an e-mail address) |
| `--service string` | — | only sessions of this service |
| `--since string` | — | only sessions open at or after this time (RFC 3339, or a duration back: 24h, 2d) |
| `--until string` | — | only sessions opened at or before this time (RFC 3339, or a duration back) |

Example:

```bash
nfltr access log --service pg --since 24h
```

## `nfltr status`

Check the relay and this machine's sign-in; on failure, diagnose the path (DNS, TCP, TLS, gRPC)

```
nfltr status [flags]
```

Tutorials: [Diagnostics](https://nfltr.xyz/docs/guides/diagnostics)

| Flag | Default | Description |
|---|---|---|
| `--json` | — | output as JSON (for scripting/CI) |
| `--quiet` | — | suppress info lines; print only the status summary |
| `--server address` | `$NFLTR_SERVER, else nfltr.xyz:443` | relay gRPC address (host:port) |
| `--tls` | `true` | server uses TLS |

Example:

```bash
nfltr status
```

## `nfltr update`

Self-update to the latest version

```
nfltr update [flags]
```

Example:

```bash
nfltr update --check
```

## `nfltr completion`

Generate shell completion script (bash, zsh)

```
nfltr completion <bash|zsh>
```

| Command | Description |
|---|---|
| `nfltr completion bash` | Generate bash completion |
| `nfltr completion zsh` | Generate zsh completion |

### `nfltr completion bash`

Generate bash completion

```
nfltr completion bash
```

Example:

```bash
eval "$(nfltr completion bash)"
```

### `nfltr completion zsh`

Generate zsh completion

```
nfltr completion zsh
```

Example:

```bash
eval "$(nfltr completion zsh)"
```

## `nfltr version`

Print version information

```
nfltr version [--json]
```

| Flag | Default | Description |
|---|---|---|
| `--json` | — | emit structured build metadata as JSON |

Example:

```bash
nfltr version
```

## `nfltr help`

Show this help

```
nfltr help
```

Example:

```bash
nfltr help
```

## `nfltr exec-guard`

Run an exec service's program as another user, ending that user's processes with the session

```
nfltr exec-guard PROGRAM [ARG...] | --sweep
```

Example:

```bash
nfltr exec-guard /usr/local/bin/claude
```

<!-- END GENERATED -->
