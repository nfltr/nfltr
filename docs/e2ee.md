# End-to-End Encryption (E2EE)

NFLTR secures communication between clients and agents with Track A (TLS
passthrough), which is end to end: the server relays opaque encrypted bytes
and **cannot** inspect, modify, or decrypt the payload.  Track B (WireGuard)
was removed on 2026-11-17.

---

## Table of Contents

1. [Overview](#overview)
2. [Track A — TLS Passthrough (L7)](#track-a--tls-passthrough-l7)
3. [Trust Model](#trust-model)
4. [Certificate Management](#certificate-management)
5. [ACME / Let's Encrypt Integration](#acme--lets-encrypt-integration)
6. [Configuration](#configuration)
7. [Metrics & Observability](#metrics--observability)
8. [CLI Usage](#cli-usage)
9. [Security Properties](#security-properties)
10. [Formal Proofs](#formal-proofs)
11. [How E2EE Improves nfltr](#how-e2ee-improves-nfltr)
12. [Recent Changes](#recent-changes)
13. [Future Work](#future-work)

---

## Overview

| Property | Track A (TLS Passthrough) |
|----------|--------------------------|
| Layer | L7 (TLS over TCP stream) |
| Protocols | HTTPS, gRPCS, any TLS-wrapped protocol |
| Root required | No |
| Server visibility | Encrypted TLS records only |
| Client setup | Standard TLS client (curl, browser, SDK) |
| Use cases | HTTPS API proxying with true E2EE |

---

## Track A — TLS Passthrough (L7)

### How It Works

```
Client                    Server (:4443)              Agent
──────                    ──────────────              ─────
TLS ClientHello ──SNI──►  SNI router extracts
                          hostname, maps to
                          agent_id
                          ──ConnectTCP(e2ee)──►
                                                      Agent receives raw TLS
                          ◄── raw TLS bytes ──►       bytes, terminates TLS
                              (opaque relay)           with its own certificate,
                                                      forwards plaintext to
                                                      origin service
```

1. **SNI Router** (the relay server's frontend/sni/router.go) — listens on a dedicated port
   (default `:4443`), reads the TLS ClientHello, extracts the SNI hostname,
   and resolves it to an agent ID.

2. **ConnectTCP with `e2ee=true`** — the raw TLS bytes are sent to the agent
   over an existing `ConnectTCP` stream with the `e2ee` flag set.  The server
   never holds the agent's TLS private key.

3. **Agent TLS termination** (`relay/client/agent/tls.go`, `relay/client/agent/e2ee_session.go`) —
   the agent terminates TLS using its own certificate (self-signed or
   user-provided) and forwards the decrypted traffic to the configured
   backend. By default an HTTP/1 session gets its own connection to an
   `http://` backend and its bytes are copied both ways; only `Host` is set
   to the backend's (the stream path). `--basic-auth`, an `https://` backend
   or an HTTP/2 client take the HTTP path (net/http and a reverse proxy):
   the agent is the only hop that reads E2EE requests, so `--basic-auth` is
   checked there.

   A share's access policy (`--share-auth`, `--share-bearer`,
   `--share-header`, `--share-ip-allowlist`) holds on E2EE share URLs too;
   see [Share policies on E2EE URLs](#share-policies-on-e2ee-urls).

   `nfltr http https://localhost:8443 --mode passthrough` ends TLS at your
   own HTTPS service instead: the agent hands the session's TLS bytes to it
   unread, and the service must hold a certificate for the share host name.
   Features that read requests (`--basic-auth`, `--route`, `--allow-path`,
   share policies) are refused in that mode.

### SNI Resolution

An E2EE host name is a share's: the relay strips the configured domain
suffix and looks the rest up as a share code, which names the agent:

| SNI hostname | Domain suffix | Resolves to |
|---|---|---|
| `<code>.e2ee.example.com` | `.e2ee.example.com` | the share's agent |
| `myapp.e2ee.example.com` | `.e2ee.example.com` | nothing: refused |

A host name naming an agent directly does not resolve. The relay cannot
read a credential at the TLS layer, and without a login an agent is reached
only through a share link its owner created.
Owners reach their own agents with a share link, or through the
authenticated `nfltr pipe`/`forward` path.

### Share Policies on E2EE URLs

The relay cannot read an E2EE session, so a share's policy is split
(the relay server's core/session/e2ee_share_gate.go,
`relay/client/agent/e2ee_share_policy.go`):

- **IP allowlist**: the relay checks the client's address when it accepts
  the connection (both SNI fronts) and closes it before forwarding anything.
  The address is the TCP peer's: behind a TCP load balancer without the
  PROXY protocol every client looks like the balancer, so the share refuses
  everyone (fails closed).
- **Basic Auth, Bearer token, required headers**: the agent checks them on
  every request after it ends TLS, before the backend (401 with a
  `WWW-Authenticate` challenge, or 403 for headers), on the HTTP path (the
  byte-stream path never applies to such sessions). The CLI hands the agent
  the policy the relay returned when the share was issued
  (`E2EESetup.RequireSharePolicy`); secrets are kept as SHA-256 digests and
  compared in constant time. The agent applies the policy to all its E2EE
  sessions, whatever host name the client asked for.
- **Fail closed**: the agent names each share it enforces in its
  `ConnectTCP` request metadata (`x-nfltr-share-policy: <code>`). The relay
  forwards a share with credentials only to a stream that names it, on
  whichever replica holds that stream (the replica link carries the share,
  and the receiving replica applies the same check); otherwise it closes the connection, logs
  `share connection refused` and counts
  `nfltr_relay_transfer_opens_total{path="sni",result="ERROR_REASON_SHARE_POLICY_UNENFORCED"}`.
  An older agent, an agent in `--mode passthrough`, or an agent that never
  received the policy (a share issued from the dashboard) therefore never
  serves a protected share's E2EE URL unchecked.


### No HTTP CONNECT

The relay is not an HTTP CONNECT proxy: a CONNECT request reaches no agent
(`TestConnectMethodNeverReachesAgent`). E2EE clients use the SNI front.

---

## Trust Model

### Track A — Certificate Pinning (TOFU)

The default trust model for TLS passthrough is **Trust On First Use (TOFU)**:

1. Agent generates a self-signed ECDSA P-256 certificate on first start
   (`WithSelfSignedTLS()`).
2. Agent logs its certificate fingerprint (`SHA256:XX:XX:...`).
3. Anyone connecting compares the certificate the E2EE hostname presents
   with that fingerprint, out of band (the relay serves the proof page, so
   the proof page alone is not the check):
   ```bash
   openssl s_client -connect <share code>.<e2ee domain>:443 \
     -servername <share code>.<e2ee domain> </dev/null 2>/dev/null \
     | openssl x509 -noout -fingerprint -sha256
   ```
4. Later connections check the same way; a different fingerprint means a
   different certificate (a restarted agent may generate a new one).

For E2EE shares no nfltr client command checks the agent's E2EE
certificate. tcp sessions are end to end encrypted in organisation mode
only (deleted pins): on a machine enrolled in an organisation,
`nfltr pipe`, `nfltr forward`, `nfltr ssh` and every `connect:`
mapping run TLS with the agent inside the session and accept only the
organisation's machine the target names (`docs/guides/connect-sidecar.md`
"End-to-end encryption"); an `nfltr serve --e2ee` service refuses a session
that is not. The client presents its machine's certificate in the same
handshake, and the agent admits only the clients the organisation's access
rules let use the service (`nfltr access allow`, below). `--cert-sha256`
pins the **relay's** TLS certificate (the connection from the client to
the relay), not the agent's.

Alternatively, users can provide their own certificates:
```go
agent.WithTLSCert("server.crt", "server.key")
```

---

## Certificate Management

### Self-Signed (Default)

```go
a, _ := agent.New(serverAddr, agentID,
    agent.WithSelfSignedTLS(),  // auto-generate ECDSA P-256
)
```

The agent logs its fingerprint on startup.

### User-Provided Certificate

```go
a, _ := agent.New(serverAddr, agentID,
    agent.WithTLSCert("tls/server.crt", "tls/server.key"),
)
```

### Certificate Fingerprint

The dashboard's agent details show the TLS fingerprint an agent advertised.
This value is what the agent advertised; compare it with the agent's own
startup output before pinning it.

### Runtime Certificate Rotation

Certificates can be rotated at runtime without disconnecting the agent.
The `GetCertificate` TLS callback ensures new connections use the fresh
certificate while existing sessions continue undisturbed.

**SDK:**

```go
a := agent.New(cfg, agent.WithSelfSignedTLS())
a.Connect(ctx)

// Later — rotate to a new self-signed cert:
newFP, err := a.RotateE2EECert()

// Or load from PEM files:
newFP, err = a.RotateE2EECertFromFiles("new-cert.pem", "new-key.pem")
```

**Protocol:** The agent sends a `_fingerprint` control frame on the
ConnectTCP gRPC stream.  The server extracts the new fingerprint and
updates the endpoint registry so the TLS info API reflects the change
immediately.  Old servers silently ignore the control frame (backward
compatible).

---

## ACME / Let's Encrypt Integration

When an agent has a stable DNS name (e.g. `myapp.tunnel.example.com`),
it can obtain trusted TLS certificates automatically from Let's Encrypt
via the ACME protocol.  This eliminates the need for TOFU fingerprint
pinning — clients trust the certificate through the normal public CA chain.

### How It Works

```
Agent                     Let's Encrypt CA
─────                     ────────────────
autocert.Manager ──────►  TLS-ALPN-01 challenge
                 ◄──────  Signed certificate
                          (auto-renewed before expiry)
```

The agent uses Go's `autocert.Manager` from `golang.org/x/crypto/acme/autocert`.
Certificates are obtained on the first TLS handshake and cached to disk for
reuse across restarts.  Renewal happens automatically before expiry.

When the certificate is renewed, the new fingerprint is sent to the server
via the `_fingerprint` control frame — the same mechanism used by manual
rotation.

### Requirements

- The agent must be reachable on port 443 from the internet (for the
  TLS-ALPN-01 challenge to succeed).
- DNS for the configured domain(s) must resolve to the agent's public IP.

### SDK Usage

```go
a, _ := agent.New(serverAddr, agentID,
    agent.WithACME(agent.ACMEConfig{
        Domains:  []string{"myapp.tunnel.example.com"},
        CacheDir: "/var/cache/nfltr/acme",  // optional, defaults to user cache dir
        Email:    "admin@example.com",       // optional, for expiry warnings
    }),
)
```

### CLI Bridge

```go
setup, err := agent.NewACMEE2EESetup(agentID,
    []string{"myapp.tunnel.example.com"},
    "/var/cache/nfltr/acme",
    "admin@example.com",
    logger,
)
```

### Security

- TLS 1.2+ with ECDHE-only cipher suites (no static RSA key exchange)
- Key exchange: Go's defaults, hybrid post-quantum X25519MLKEM768 first (X25519 and P-256 for older clients)
- Certificate cache directory created with `0700` permissions
- No fingerprint is advertised until the first handshake obtains a
  certificate (the relay drops the `ACME:pending` placeholder older agents
  send); until then no path to the agent is end to end

---


---

## Configuration

### Feature Flags

| Flag | Default | Description |
|---|---|---|
| `e2ee.tls_passthrough.enabled` | `false` | Enable TLS passthrough on `:4443` |
| `e2ee.tls_passthrough.port` | `4443` | E2EE TLS listener port |
| `e2ee.domain_suffix` | `.e2ee.localhost` | SNI domain suffix for agent resolution |

### Agent Options

| Option | Description |
|---|---|
| `WithSelfSignedTLS()` | Generate self-signed ECDSA P-256 cert |
| `WithTLSCert(cert, key)` | Load certificate from PEM files |

---

## Metrics & Observability

E2EE share connections count on the transfer families with `path="sni"`
(every family: `docs/reference/metrics.md`; every path:
the hosted relay's data-paths reference):

| Metric | Type | Labels | Description |
|---|---|---|---|
| `nfltr_relay_transfer_opens_total` | Counter | `path`, `result` | Connections routed via SNI (`ok`) and refused ones by `ErrorReason`: `PROTOCOL_UNSUPPORTED` (no SNI parsed), `AGENT_NOT_FOUND` (host name not resolved), `DIRECTORY_UNAVAILABLE` (share store), `SHARE_IP_REFUSED` (outside the share's IP allowlist), `SHARE_POLICY_UNENFORCED` (no agent stream enforces the share's credentials) |
| `nfltr_relay_transfer_active` | Gauge | `path` | E2EE TLS passthrough connections open now |
| `nfltr_relay_transfer_duration_seconds` | Histogram | `path` | Duration of E2EE TLS passthrough sessions |

---

## CLI Usage

### Agent-Side E2EE Flags

All eleven `nfltr` exposure commands support E2EE TLS termination via
identical flags:

| Flag | Env var | Default | Description |
|------|---------|---------|-------------|
| `--e2ee` | `NFLTR_E2EE` | `false` | Enable E2EE with an auto-generated self-signed cert |
| `--e2ee-cert` | `NFLTR_E2EE_CERT` | — | TLS certificate file (implies `--e2ee`) |
| `--e2ee-key` | `NFLTR_E2EE_KEY` | — | TLS private key file (implies `--e2ee`) |

Providing `--e2ee-cert` and `--e2ee-key` automatically enables E2EE without
needing `--e2ee`.

#### nfltr http (HTTP proxy)

```bash
# Self-signed — auto-generated ECDSA P-256 cert
nfltr http 8080 --e2ee

# User-provided certificate
nfltr http 8080 --e2ee-cert server.crt --e2ee-key server.key
```

When E2EE is enabled, `nfltr http` opens a second gRPC stream (`ConnectTCP`)
alongside the primary `ConnectHTTP` stream.  HTTP requests arriving via the
server's SNI router on `:4443` are TLS-terminated on the agent and
reverse-proxied to the local service.  Standard HTTP requests via `:8080`
continue to work in parallel — the two paths coexist.

#### nfltr serve (TCP service)

End-to-end encrypted TCP is organisation mode
(`docs/guides/org-enrolment.md`): each machine enrols once with a
single-use token and the root's fingerprint, the root's access rules say
who may use a service, and a client names the machine:

```bash
# On the service's machine web-1 (enrolled under its account name)
nfltr serve pg --forward localhost:5432 --e2ee --agent db
# Once, on the root's machine: group db may use pg on web-1
nfltr access allow db web-1/pg
# On a client machine in group db: end to end by default
nfltr pipe web-1/pg
```

A service served in organisation mode needs `--e2ee`
(`e2ee: true` under `nfltr up`): without it the service is plain, and
the relay could open a session of its own and reach it. A plain
session is refused (exit 4, `ERROR_REASON_E2EE_REQUIRED`), since the relay
could read it. A service without `--e2ee` serves plain sessions only. A client no access
rule lets use the service (no rule, no session; or revoked, or expired) is refused in the TLS
handshake: exit 10, `e2ee_client_refused`, distinct from a reset.

An organisation session (direct paths on by default; `direct: false`,
`--direct=off` opt out) or a capability-address session that asks
(`--direct`) moves to a QUIC connection between the two machines under the same TLS; the other
end proves its organisation certificate and a token keyed by this
session's exporter, so a relay can withhold a direct path, never redirect
one (ProVerif `spec/proverif/e2ee_tcp.pv` of github.com/nfltr/nfltr/relay,
`BIND:direct.*`). Each end learns the other's public address.

On the client the mode is the machine's own, never the relay's word: a
machine enrolled in an organisation opens every session in organisation
mode; one whose enrolment exists but cannot be read refuses the session
rather than open it plain; `--plain` on `nfltr pipe`, `nfltr forward`
and `nfltr ssh`, or `plain: true` on a `connect:` mapping, opens
that one session or mapping plain on purpose (never config-wide or by
environment); a machine that is not enrolled opens plain sessions. A
service that is not in organisation mode gets exit 7 (`e2ee_pin_mismatch`)
naming `--plain`. A revoke (`nfltr machines revoke`) cuts the
revoked machine's open sessions when the issuer's CRL reaches the other
end: seconds by the push, at most 10 minutes if the relay withholds it,
and within 1 hour if the relay replays an older status (the access rules
end 60 minutes after their status was signed; a CRL past its day ends
every session under that issuer). Where the relay renews an organisation's
machines, those machines' rules are in the version the root signed for the
relay, and the relay's stamp names the newest version it holds: rules end 60
minutes after the stamp, and a machine that holds an older version than its
stamp names admits no machine the relay renewed. A relay that signs a false
stamp keeps the old rules for them until the machine is shown the next
checkpoint (below), 7 days at most.

When the issuer and the relay are both compromised, the issuer can keep
signing fresh CRLs and the relay can keep a removal, or the root's
revocation of the issuer itself, away from a machine. The member log's
checkpoint bounds that: the root or an admin machine signs one at least
every 3 days (`nfltr daemon` on an admin machine renews it), naming the
log's head and the root's CRL of issuers it holds, and a machine admits no
one once its newest checkpoint is 7 days old. A machine takes a newer
checkpoint only once it holds the removals and the CRL of issuers that
checkpoint names. So a revocation reaches every machine, or every machine
stops admitting, within 7 days of it, whatever the relay and the issuer do,
as long as every admin machine that is on learns of it. An admin machine
that the relay and a compromised issuer both keep behind renews the
checkpoint of the log it holds, which does not name the revocation: the 7
days then start at its last one (relay `spec/rootheld/MemberLog.tla` `CheckpointBound`; relay
`client/orgid` `TestCheckpointWithheldIssuerRevocation`; demo smoke row 19). The
checkpoint also names the numbers of the root's newest access rules and
version of rules and members. A machine keeps the highest it was shown, on
disk, and admits by no older list, whatever the issuer's status or the
relay's stamp says; an admin machine reads both lists before it signs
(relay `spec/rootheld/RulesFloor.tla`; `client/orgid`
`TestCheckpointEndsOlderRules`, `org/orgpki`
`TestAFalseStampAndAWithheldCheckpointEndInSevenDays`). A stamp's own number
raises nothing: a relay that names a false high one would lock members out
for good. The limit that remains: until the next checkpoint arrives, a
liar's older list admits, and the machine cannot tell; afterwards it logs
both numbers. The
three bounds: seconds when the relay delivers; 24 hours when the relay
withholds a CRL; 7 days when the issuer and the relay are both
compromised. The cost: if no admin machine runs for 7 days, every machine
admits no one until one does (the agent and `nfltr org status` warn from
day 5).

A gRPC service is a tcp service (`nfltr serve grpc --forward localhost:50051`, or `tcp:` under
`nfltr up`); the former grpc command folded into it
(`docs/guides/grpc-over-connect.md`).

#### nfltr serve --ssh (embedded SSH)

```bash
# Shell sessions are SSH end to end (the relay carries SSH's bytes). The
# agent ends no TLS and serves no HTTP, so serve --ssh has no --e2ee.
# The machine is enrolled in an organisation (nfltr org join): its host key
# is its SSH host certificate, signed by the organisation's issuer; a
# machine not enrolled is refused. There is no other host key and no first
# use.
nfltr serve ssh --ssh --authorized-keys ~/.ssh/authorized_keys
# On the client (an enrolled machine): nfltr ssh pins the organisation's
# host certificates itself and refuses a revoked machine.
nfltr ssh web-1/ssh
```

The host certificate (`golang.org/x/crypto/ssh`) restates the machine's
x509 certificate: the same key, its name `<name>.<org id>.internal` as the
only principal, the same lifetime. The issuer signs it with its own key,
which the root certifies, and only for a certificate of its own log (a name
not revoked). `nfltr ssh` pins that key itself and refuses a revoked
machine; plain OpenSSH has no such pin. Design and tests:

### Browser-facing installed-agent HTTP access

Optional browser-facing E2EE already exists for the installed-agent HTTP-style
surfaces that proxy a local backend through the agent. These commands expose a
browser-usable HTTPS endpoint through Track A TLS passthrough when `--e2ee` is
set:

- `nfltr http`

The adjacent raw tunnel command `nfltr serve` is end to end in
organisation mode only (`--e2ee`), with this
machine's organisation certificate: no `--e2ee-cert`, `--e2ee-key` or
`--acme-domain`. `nfltr serve --ssh` has none: SSH is its end-to-end layer.

Those commands generate or load a certificate on the agent, publish the
fingerprint to the server, and serve the client connection through the SNI
router without the server holding the private key.

### Client-Side Connection

#### TLS Passthrough (Track A)

```bash
# Anyone with the share link: its E2EE URL
curl https://<code>.e2ee.example.com/

# Check the agent's certificate against the fingerprint the agent printed
openssl s_client -connect <code>.e2ee.example.com:443 \
  -servername <code>.e2ee.example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256
```

`nfltr forward <target>` is not a Track A path: it reaches the
agent's service through the relay, end to end encrypted in organisation mode
from an enrolled machine (a service served with `--e2ee` refuses it
otherwise, and admits only the clients the access rules name), plain bytes from a
machine that is not enrolled or with `--plain`; its `--cert-sha256` pins the
relay's TLS certificate, not the agent's.

```bash
# Owner (enrolled): TLS with the agent inside the session; --cert-sha256 = the relay's certificate
nfltr forward myagent/tls --listen :4443 --cert-sha256 SHA256:AB:CD:EF:...
```

---

## Security Properties

### What the Server Cannot See

| Track | Server visibility | Server CANNOT see |
|---|---|---|
| Track A | TLS record boundaries, SNI hostname, data volume | HTTP headers, bodies, URLs, cookies |

### Forward Secrecy

Track A enforces forward secrecy via TLS configuration:

- **TLS 1.3** — all cipher suites provide forward secrecy (default)
- **TLS 1.2** — only ECDHE cipher suites are permitted:
  - `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`
  - `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`
  - `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`
  - `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`
  - `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`
  - `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`
- Key exchange: Go's defaults, hybrid post-quantum X25519MLKEM768 first (X25519 and P-256 for older clients)

### A Compromised Relay

The server acts as an opaque relay for Track A.  Compromising the server
does not reveal the plaintext of past Track A sessions, nor of later ones
whose client checks the agent's certificate (a pin, or the fingerprint
compared out of band), because:

- Track A: Server never holds the agent's TLS private key
- Forward secrecy ensures past sessions cannot be decrypted even if
  long-term keys are compromised

### Implementation Files

| Component | File |
|---|---|
| SNI Router | the relay server's frontend/sni/router.go |
| TCP tunnel dispatcher | the relay server's core/session/dispatcher_tcp.go |
| Agent TLS termination | `relay/client/agent/tls.go` |
| Agent TCP tunnel + E2EE sessions | `relay/client/agent/tcp.go`, `relay/client/agent/e2ee_session.go` |
| Exported E2EE setup (CLI bridge) | `relay/client/agent/tls.go` (`E2EESetup`) |
| Agent reach authorization | the relay server's internal/adapters/inbound/relay/agent_reach.go |
| E2EE metrics | `relay-core/platform/metrics/metrics_tunnels.go` |
| CLI cert pinning | `cmd/nfltr/internal/transportcli/tcp_connect.go` |
| CLI E2EE flags (http) | `cmd/nfltr/internal/tunnelcli/cmd_http.go` |
| CLI E2EE flags (tcp) | `cmd/nfltr/internal/transportcli/tcp.go` |
| CLI E2EE wiring (http) | `cmd/nfltr/internal/tunnelcli/main_tunnel_runtime.go` |
| Agent identity (proof page) | the relay server's internal/adapters/inbound/relay/e2ee_identity.go |
| ACME cert management | `relay/client/agent/acme.go` |

---

## Formal Proofs

Every E2EE path has a symbolic model, checked with ProVerif, in which the
attacker controls the relay (every relay, when the two ends sit on
different relays or replicas, and the link between them), the network,
TURN and the mailboxes. Each model states what must hold and what must
fail; a planted mistake in each check (skip the pin, accept a key from the
relay, fall back to plaintext, ...) must make a proof fail, so the proofs
are run on every change.

TLS 1.3, DTLS-SRTP and SSH are not re-proven:
each is assumed to be an authenticated channel to whoever holds the key the
other end checked, as their published proofs show. What is proven is how
each end learns and checks the other's key.

| path | proven against a hostile relay | not protected against a hostile relay |
|---|---|---|
| organisation TCP (an enrolled machine, `e2ee: true`) | secrecy and authenticity of the session with the machine the client named, checked through the organisation's root (the relay holds no key it accepts); the service reached only by enrolled machines its access rules (`nfltr access allow`, signed by the root) let use it; a revoked or expired machine refused at both ends, its open sessions cut when the CRL reaches the other end; no downgrade to plain on the relay's word (only `--plain` or `plain: true`, per session or mapping) | a root fingerprint taken from anything the relay shows; a revoke, or a root rotation, that the relay withholds: up to 10 minutes for a revoke (the fresh read), up to the CRL's day (24 hours) if it withholds every read, while a rotation waits until it gets through; an issuer key stolen, within its groups, until its 30 days end or a rotation |
| E2EE share URLs | the share's credential, against visitors, with an honest relay on any replica | a share whose agent holds no certificate of its own for the share's host name (`--e2ee-cert`): the relay ends its TLS, since agents get no certificate under the relay's domain; the credential (the relay issued it) |
| `nfltr serve --ssh` | as OpenSSH's host certificates: only a certificate for the name ssh asked for, signed by the organisation's issuer (`nfltr ssh`), no first use | a revoked machine until its certificate ends (at most 24 h) on a plain `ssh` that names no `RevokedHostKeys`, or once the CRL lapsed (`nfltr ssh` passes the revocation list the machine keeps of the CRL), and a stolen issuer key until a rotation replaces it |
| P2P calls and transfers | with `--e2ee-key-file` on both: secrecy and authenticity, media included; without it, equal fingerprints on both machines mean no one is in the middle | without a key file and without comparing the fingerprints |
| moving an organisation's issuer (`nfltr org move`, github.com/nfltr/nfltr/relay `spec/proverif/orgmove.pv`) | the issuer key reaches only the new machine; the root does not move (HPKE to its single-use receive key, carried out of band); it imports only its organisation's own bundle (the root it was given) fenced for its own key; the root's holder renews it from afar: it certifies only the pinned issuer key on that key's signed request, and the issuer installs only the root's answer for its own key and log head, also after the new machine is compromised (no root, no certificate of another key); bindings `BIND:move.*`, `BIND:renew.*` checked against the code | a receive key taken from anything the relay shows; a copy of the old disk made before the move (the issuer key until the issuer certificate ends) |

First use: a pin, a fingerprint, an SSH host key or a key file is only as
good as the way it reached the other end. Carry it yourself (the agent's
output, a file you copy); never take it from a page the relay serves.
P2P without a key file trusts the relay on every connection.
With an organisation, a machine's only first use is the root's and the
recovery key's fingerprints and its single-use token, delivered by your
own provisioning (`docs/guides/org-enrolment.md`): organisation TCP needs
no pin. (`serve --ssh` host certificates: see its row.)

---

## How E2EE Improves nfltr

### Before E2EE

Without E2EE, tunnel traffic flows through the server in cleartext at the
application layer.  The server can inspect HTTP headers, request bodies,
and response payloads.  While the gRPC transport between the agent and
server is TLS-encrypted, the server itself acts as a man-in-the-middle by
design — it decodes requests and re-encodes them for forwarding.

This is acceptable for many self-hosted scenarios where the server operator
is trusted, but becomes a concern when:

- The server is operated by a third party (SaaS deployment)
- Regulatory requirements demand proof that intermediaries cannot read data
- The tunnel carries credentials, API keys, or sensitive health/financial data

### After E2EE

With E2EE enabled, the server becomes an **opaque byte relay**.  TLS
termination moves from the server to the agent.  The trust boundary shrinks
from "server + agent" to "agent only":

```
Before:   Client ──TLS──► Server (decrypt/re-encrypt) ──TLS──► Agent ──► Backend
After:    Client ──TLS─────────────(opaque relay)──────────────► Agent ──► Backend
```

**Key improvements:**

| Property | Without E2EE | With E2EE |
|----------|-------------|-----------|
| Server can read traffic | Yes | No — sees only TLS records |
| Server compromise exposes data | Yes | Past sessions: no (forward secrecy). Later ones: only to clients that check the agent's certificate (a pin); a browser on the share domain's certificate is not protected, and the relay holds the share credentials it issued |
| Certificate control | Server-managed | Agent-managed (self-signed or user-provided) |
| Client verification | Trusts server's TLS cert | Pins agent's cert fingerprint (TOFU) |
| Regulatory compliance | Requires trusting intermediary | The relay cannot read organisation-mode sessions; it still sees metadata (who, when, how much) |

### CLI Integration

Adding `--e2ee` to every nfltr command means users get E2EE with a single
flag — no SDK code required:

```bash
# Before: E2EE only available via Go SDK
a := agent.New(cfg, agent.WithSelfSignedTLS())

# After: one flag for any nfltr command
nfltr http 8080 --e2ee
nfltr serve pg --forward localhost:5432 --e2ee
```

The fingerprint is displayed in the connection banner so operators can
compare it with what a browser shows for an E2EE share:

```
Agent ID         myapp
Auth             abc12345… (api-key)
Encryption       /browse/ and share links: the relay can read this
Fingerprint      SHA256:34:62:21:96:48:81:27:D7:1C:94:...
Forwarding       https://nfltr.xyz/browse/myapp/ → http://localhost:8080
```

---

## Recent Changes

### net.Pipe Deadlock Fix (`relay/client/agent/tcp.go`)

The `handleE2EESession` function creates a `net.Pipe` to bridge gRPC
byte frames to Go's `crypto/tls` library.  The initial implementation
flushed buffered TLS ClientHello data via `rawConn.Write()` **before**
starting the TLS server.  Because `net.Pipe` is synchronous (writes block
until the other side reads), this caused a deadlock: the write blocked
waiting for `tlsSide.Read()`, but the TLS server hadn't started yet.

**Fix**: The buffered data flush was moved into a goroutine so it runs
concurrently with `server.Serve()`, which starts the TLS handshake and
consumes from `tlsSide`:

```go
// Before (deadlock): sequential flush then serve
rawConn.Write(buffered)  // blocks — nobody reading tlsSide yet
server.Serve(ln)          // never reached

// After: concurrent flush + serve
go func() { rawConn.Write(buffered) }()  // runs concurrently
server.Serve(ln)                          // TLS handshake consumes data
```

### Exported E2EESetup Type (`relay/client/agent/tls.go`)

`nfltr http` runs on the agent SDK (`agent.New`) and opens its E2EE
`ConnectTCP` tunnel through an exported `E2EESetup` type that wraps the
internal `e2eeTLSConfig` (`cmd/nfltr/internal/tunnelcli/main_tunnel_runtime.go`):

- `NewE2EESetup(agentID, certFile, keyFile, logger)` (or `NewACMEE2EESetup`
  with `--acme-domain`) — creates the setup
- `Fingerprint()` — returns the SHA-256 fingerprint for metadata
- `RunTCPTunnel(ctx, client, dial, streamCtx, ...)` — starts the TCP tunnel

---

## Future Work

### Completed

- ~~**E2EE smoke tests (multi-pod passthrough, `nfltr http --e2ee`)**~~ — their API-key compose stacks were
  deleted with the key cut (2026-11-18); no machine-certificate
  stack replaces them yet.

- ~~**E2EE flags on all tunnel commands**~~ ✅ — `--e2ee`, `--e2ee-cert`,
	`--e2ee-key` now supported on all 10 relevant CLI exposure commands:
	`http`, `tcp`, `grpc`, `shell`, `watch`, `share`, `terminal`,
	`tail`, `command`, and `ai`.

- ~~**Certificate rotation**~~ ✅ — agents can rotate their E2EE TLS
  certificate at runtime via `RotateE2EECert()` / `RotateE2EECertFromFiles()`.
  The new fingerprint is sent to the server as a `_fingerprint` control frame
  on the ConnectTCP stream, which updates the endpoint registry and TLS info
  API automatically.  No disconnect required.

- ~~**ACME / Let's Encrypt integration**~~ ✅ — agents with stable DNS names
  obtain trusted certificates automatically via `autocert.Manager`.  The
  `WithACME(ACMEConfig{...})` option and `NewACMEE2EESetup()` CLI bridge
  handle issuance, caching, and auto-renewal.  Fingerprint updates on renewal
  use the same `_fingerprint` control frame as manual rotation.

- ~~**Hybrid key exchange**~~ ✅ — the E2EE TLS config leaves key exchange
  to Go's `crypto/tls` defaults: hybrid X25519MLKEM768 (X25519 combined with
  ML-KEM-768) when both sides offer it, otherwise classical X25519 or P-256
  (`TestE2EETLSNegotiatesPostQuantum`, github.com/nfltr/nfltr/relay/client/agent).
  The session key holds while either half holds. Certificates and every other
  signature stay classical, so this is no claim of resistance to a quantum
  attacker (see the [threat model](../web/docs/guides/threat-model.md)).


### Short-Term

- **Certificate rotation API endpoint** — expose an HTTP endpoint on the
  agent's internal API (e.g. `POST /api/v1/rotate-cert`) so external
  orchestrators or cron jobs can trigger rotation without embedding the SDK.

### Medium-Term

- **Traffic Policy integration** — a future Traffic Policy
  engine could apply E2EE rules declaratively:
  ```yaml
  on_tcp_connect:
    - type: e2ee-tls
      config:
        cert_source: self-signed  # or acme, or file
  ```
