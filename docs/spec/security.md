# Security

This file summarises the trust model of the relay and the nfltr client as
implemented here. The relay's core is
`relaycore/`; the relay server around it (accounts, storage, the
dashboard, administration) is not in this repository, and its controls are
said here without a file. The threat model is
[web/docs/guides/threat-model.md](../../web/docs/guides/threat-model.md)
(the attacker, what is proven, what is not, the cryptography and the
release keys). This file maps it to code.

## Trust boundaries

| # | Boundary | Main control | Code |
|---|---|---|---|
| B1 | Browser ↔ relay HTTPS | Dashboard sessions. Agent content is served from its own origin | — |
| B2 | Client ↔ relay gRPC/HTTP identity | Machine certificate → identity is derived by the relay from the machine id the certificate names, not taken from client metadata. The client verifies the relay by system roots, or by a saved certificate pin for your own relay | `relay/client/machinecert/files.go`, `relay/client/relaytrust/relaytrust.go:34-100` |
| B4 | Relay → agent HTTP proxy | Per-tenant routing; the relay session is not forwarded | `relaycore/frontend/http` |
| B9 | External caller → webhook → mailbox | Bearer token (SHA-256 stored) or GitHub HMAC (a secret per webhook). 64 KiB, 600/min; failures are limited per IP and audited | the relay server |
| B12 | Account principal → mailbox | Only the owner's principals append, pull or ack its mailboxes, and a machine only those held by a machine its group's reach lets it dial (the first machine to touch a mailbox holds it; the owner's signed-in session reaches all); the relay records the sender and how it authenticated (`sender_kind`) | the relay server |

**What a visitor sends never changes what the relay decided.** The relay
removes a request's hop-by-hop headers (`Connection`, what it names,
`Keep-Alive`, `Proxy-*`, `TE`, `Trailer`, `Upgrade` but for a protocol
upgrade) once, before it sets any header of its own, and with them the
visitor's copies of the relay's headers, spelled with dashes or underscores
(`relaycore/frontend/http/hop_headers.go`, `WithoutHopByHop`). So the
service a share is for and the visitor's address reach the agent as the
relay set them (`TestAShareOfOneServiceReachesNoOther`,
`TestAVisitorsConnectionDropsNoHeaderOfTheRelays`). The agent does the same
where it ends the visitor's TLS (`TestE2EEEdgeSpellingsAndConnection`).
Where the relay ends it, a service's own `Connection` never reaches the
visitor (`TestAServicesConnectionNamesNoHeaderOfTheRelays`).

## Credentials

| Credential | Where it lives | Who must not see it |
|---|---|---|
| Machine key | Made on the machine, `machine.key` (0600) beside the config, or `NFLTR_MACHINE_KEY` in a process's start environment; its certificate (24 h, renewed) in `machine.json`. Never argv, never sent | Every process the machine starts on behalf of someone else. The relay holds only the certificate it signed (`relay/client/machinecert/files.go`) |
| Release signing key | Held by the maintainer, apart from this repository and its CI; it signs `SHA256SUMS` before a release is published | Everyone |

**Revoking a machine ends what it opened.** Removing a machine from the
relay's machines file (reloaded on change, `relaycore/keyfile/keyfile_reload.go`)
or revoking it in the accounts store ends, on every replica, every
connection the machine authenticated (`relaycore/core/identity/live.go`):
an agent's streams, agent link and data connections, a client's data
connections and held requests, and so the sessions on them, share visits
included. The agent stops with an auth error and does not redial; a
client's open session ends `auth` (`pipe` exit 2). Bound and tests:

| What is revoked | The relay delivers it | The relay withholds the push | The relay withholds everything, or replays an older signed copy | Code and test |
|---|---|---|---|---|
| An access rule (`nfltr access remove`) | 30 seconds | 10 minutes (the machine reads the relay's status copy every 2 minutes, `orgid.StatusEvery`) | 60 minutes after the issuer signed the status the machine holds (`orgid.RulesLife`); a replayed status is the same age, so the same bound. For a machine the relay's hosted signer renews, the rules are those of the root's newest version the other end holds, or of its status when newer, for 60 minutes after the signer's stamp, which names the newest version the signer holds; under a stamp that names a newer one than the other end holds, none. A signer that lies in its stamp, or an issuer that lies in its status, keeps the old rules until the machine is shown the next checkpoint, which names the numbers of the root's newest lists: 7 days from the last checkpoint that did not name them (`orglog.MaxCheckpointLife`, relay `spec/rootheld/RulesFloor.tla`) | `relay/client/orgid/policy.go`, `delegation.go` (`hostedRules`); the CLI's result line (`learnBound`, `cmd/nfltr/internal/orgcli/access.go`); `TestAccessRulesEndWithTheStatusAge` |
| A machine's organisation certificate (`nfltr machines revoke`, the issuer's CRL) | Seconds: each end checks its open sessions against the new CRL | 10 minutes: the machine's own fresh read of the CRL (`orgid.FollowEvery`) | 24 hours: the CRL the machine holds ends (`orgpki.CRLLife`) and so does the revoked certificate (`orgpki.MachineLife`); an SSH host certificate used by plain `ssh` also ends in 24 hours (`orgpki.HostLife`) | `relay/org/orgpki/profile.go`, `relay/client/orgid/follow.go`; `orgRevoked` (`cmd/nfltr/internal/fleetcli/machinerevoke.go`); `TestOrgFreshCutsOnAWithheldCRL` |
| A member removed from the member log, or an issuer revoked by the root | When the entry or the root's CRL of issuers reaches the machine | No separate bound | 7 days: a serving machine admits nothing once its newest checkpoint has lapsed, and takes a checkpoint only when it holds what the checkpoint names (`orglog.MaxCheckpointLife`). It counts from the last checkpoint an admin machine signed without the removal: one the relay and the issuer together keep behind signs such a one until it learns of the removal | `relay/client/orglog/checkpoint.go` |

A replayed copy gains a relay nothing over withholding: every bound in the
last column is counted from the time in the signed copy (the status's
signing time, the CRL's next update, the checkpoint's signing time and
life), not from when the machine received it.

### Non-dumpable processes

On Linux every nfltr process is non-dumpable:
`cmd/nfltr/nondumpable_linux.go:12` (nfltr), and so is the relay server, so a same-uid process cannot read a
key from `/proc/<pid>/environ` (`TestNfltrProcessIsNotDumpable`).

## Your own relay (beta)

`nfltr-relay serve --data-dir` (also `nfltr relay serve`, through nfltr's
plugin dispatch) runs the relay core with secure defaults.
Anything less is refused at start:

- **Always TLS.** On loopback with neither form the relay makes a
  self-signed certificate; a non-loopback `--listen` needs `--tls-cert` and
  `--tls-key`, or `--tls-self-signed` (ECDSA P-256 in `<data-dir>/tls/`,
  kept across restarts; every start prints the SHA-256 fingerprint), or
  `--tls-auto` (one public name's certificate by ACME TLS-ALPN-01, RFC 8737,
  kept with its key and the account key 0600 in the same directory; only a
  handshake for that name gets it, any other the self-signed one). Half a
  key pair, or two forms, is refused.
- **Machine certificates only.** The data dir holds the machine CA
  (`machine-ca/`, its key 0600) and the `machines` file; the first start
  writes machine `admin`'s single-use enrolment code to
  `<data-dir>/admin-enrol-code` (0600, valid 24 h), never printed, logged or
  put on argv; `nfltr-relay machines code` mints the others.
- **Internal plane on loopback.** Internal and metrics ports bind
  127.0.0.1 on kernel-chosen ports (`ports.json`), the metrics port at a
  fixed one with `--metrics-port`; the internal
  `/api/v1/my/agents` needs a machine certificate.
- **Pinned settings.** `SECURITY_TRUST_LOOPBACK=false`,
  `SECURITY_GOOGLE_ENABLED=false`,
  `SECURITY_SQL_ENABLED=false`, whatever the parent env says. A data directory readable by group or others is
  refused.
- **Clients** trust it through a certificate pin or a CA-issued certificate
  (`relay/client/relaytrust`). A pin adds trust in
  one certificate and never weakens verification of another host.
- **Certificate files reload.** The `--tls-cert`/`--tls-key` pair is
  checked on a handshake at most every 10 s and a changed pair is served
  without a restart; a pair that does not load keeps the current one.
- **Shares only on the operator's domain.** `--share-domain D` turns on
  share links as `<code>.D`; with TLS, end-to-end ones are routed by SNI on
  the relay's one port, which the link names unless it is 443. The relay
  never terminates them: the sharing agent holds the `*.D` certificate
  (`e2ee_cert` or `NFLTR_E2EE_CERT`); without one it asks Let's Encrypt,
  which cannot issue for a private domain. Without `--share-domain` a share
  is refused with 400 and its reason.
- Not in the beta: dashboard, HA or several replicas,
  Postgres or Redis, ACME. Each key
  in the relay's key file is its own account
  ([self-hosted-relay-identity.md](../guides/self-hosted-relay-identity.md)).

**No egress.** A setup on your own relay calls nothing on its own except
the relay, the git origin the user configures and, from machines that run
Claude, the model provider. Hosted-only defaults (public STUN, the
api-origin probe) apply only when the relay is nfltr.xyz;
`nfltr update` and `nfltr login` reach nfltr only when the user runs
them. Claude
Code's own non-essential traffic is off with
`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` on those machines. Proof:
`TestSelfHostedSetupResolvesNoOtherHost` (`cmd/nfltr/internal/selfhostedtest/no_egress_test.go`,
every DNS query trapped).

## What the relay can and cannot see

| The relay sees | The relay does not see |
|---|---|
| Account, agent ids, labels, capabilities, connection times, frame sizes and timing | Machine keys (made on each machine, never sent) |
| The signed-in HTTP tunnel address `/browse/<agent>/` (TLS ends at the relay; requests reach the agent over its gRPC stream, `cmd/nfltr/internal/tunnelcli/main_tunnel_runtime.go`), tunnels with `--allow-path` or `--e2ee=false`, shares on a relay without `e2ee.tls_passthrough.base_domain` (nfltr.xyz sets it, so its share links pass TLS through to the agent's certificate), raw TCP tunnel bytes | — |
| Always: which machine connects to which, when, sizes and timing | E2EE TLS passthrough content (SNI only), embedded SSH |

A compromised relay can deny service, drop or delay messages, and
observe metadata. Whoever holds nfltr.xyz could serve a tampered
install.sh; `nfltr update` checks the release signature with a key built
into nfltr, so an installed client does not take a tampered release.

## Open items

- `trust_loopback` refuses a loopback request that carries `Forwarded`,
  `X-Forwarded-For` or `X-Real-Ip` (`TestTrustLoopbackRefusesProxiedRequests`),
  but still trusts a same-host reverse proxy that adds none of them. Your
  own relay pins it off (above).
- The relay rechecks a dashboard WebSocket or event stream's session every
  30 s and ends it after logout (`TestLongRequestsEndWithTheirSession`);
  browse-origin session WebSockets the relay serves itself are not
  rechecked.

## Known and accepted

What we looked at and left as it is: what it is, who can use it, for how
long, and why.

- **A machine code of your own relay cannot be taken back.** Whoever holds
  a code that the relay made for an invited person can enrol one machine
  with that relay, until the code is used or its hour is over, also when the
  person was removed in the meantime. Accepted: it reaches no machine and no
  service of the organisation, which the member log alone decides; revoking
  that machine at the relay ends it; nfltr.xyz makes no such codes.
- **What a person signed while they could stays.** When a person's sign-in
  ends, the machines that already joined by their codes stay until somebody
  removes them. Accepted: that is what a removal is for, and a pause that
  took machines out could not be undone by signing in again.
- **A checkpoint signed by such a machine still counts**, for as long as its
  key is in the member log. Accepted: a checkpoint says how new the log is
  and adds nothing to it, and it is good for 7 days.
- **A laptop handed on whose program was changed to hide the second person**
  is the first person's machine to the relay, until it is revoked. Accepted:
  whoever has the laptop then has the first person's key as well, which no
  check can tell apart. Revoke a machine before you hand it on.
- **A machine that only the relay knows is revoked by the relay's word.** A
  relay that lies about which machine has a name can make a revoke end
  another of its own enrolments, once per revoke. Accepted: such a machine is
  in no organisation, a relay can drop its own enrolments anyway, and a
  machine of the organisation is revoked by the name in its signed records.
- **A name can match an open `ci-*` code.** An invited person's machine may
  take a free name that begins so, for as long as it is a member. Accepted:
  such a code keeps no single name, and the machine gets the rights of its
  own person alone. A name that an access rule, an approver's place or a
  code for that one name keeps is refused to it.
- **Whoever makes a code decides the names, also one an access rule
  names.** That is the owner, an admin, or a machine that was given the power
  to add machines; with a `ci-*` code its holder picks among those names, for
  the code's life and its number of machines. Accepted: that power is given
  by name and confirmed, and this is how a machine that a rule waits for
  gets its name.
- **`--json` output carries names as they are**, direction marks included,
  for whoever chose the name and as long as it stands. Accepted: it is for
  programs, which need the exact value; text for a terminal is escaped.
- **The approval page shows names and reasons without quotation marks.**
  Whoever asks for access chooses the reason, for the life of the request.
  Accepted: the page sets them as text, never as markup, each in its own
  place, and what is signed is the request itself.
