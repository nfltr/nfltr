---
title: Threat Model
head_title: Threat Model — NFLTR Docs
description: "NFLTR's network threat model: the relay operator and every relay are treated as hostile for data. What the formal models prove about enrolment, end-to-end encrypted sessions, direct paths and revocation, what they do not prove, what every relay still sees, and the measured cost of direct and relayed sessions."
section: Guides
lead: "The relay that connects your machines is treated as an attacker for everything it carries. This page states what that attacker cannot do, which model or test checks each statement, what is not protected, and what the relay still sees. Each measured number names its setup and its limits."
---

***

## The attacker {#attacker}

For the data of a session, the attacker is the relay: its operator, every relay and replica a session crosses, the links between them, the network around them and anything they store. It can read, change, replay, reorder, drop and inject every message it carries, issue itself certificates for its own domain, and run machines of its own on the same relay. It does not hold the keys that stay on your machines: the organisation's root, the issuer's key and each machine's own key.

The relay is trusted for nothing about secrecy or authenticity. It is relied on for availability only: a hostile relay can always delay or refuse a session, and nothing on this page says otherwise.

The scope is the network layer: machine identity in an organisation, the end-to-end encrypted sessions between enrolled machines, direct paths, revocation, and capability addresses.

## Architecture {#architecture}

<div class="table-wrap">

<table>
  <tr><th>Part</th><th>Where it runs</th><th>What it holds</th></tr>
  <tr><td>Organisation root</td><td>The owner's machine, offline from the relay</td><td>The root key. It certifies the issuer and signs root rotations, with two separate recovery keys: two of the three replace the third, so one stolen key does not take the organisation (<a href="/docs/guides/organisations#recovery-key">an organisation made before v2.1.146</a> has that once its owner replaced a key with two).</td></tr>
  <tr><td>Issuer</td><td>One machine of the owner's</td><td>The issuer key. It enrols machines from single-use tokens, renews their certificates and publishes the revocation list.</td></tr>
  <tr><td>Enrolled machine</td><td>Every machine of the organisation</td><td>Its own key and certificate, its groups, the root's fingerprint (delivered by your own provisioning, never by the relay) and the current revocation list.</td></tr>
  <tr><td>Relay</td><td>nfltr's hosted service, or a machine of yours</td><td>Accounts and routing. It passes sessions between machines that each keep one outgoing connection to it, and it carries the enrolment, renewal and revocation messages, which it cannot forge.</td></tr>
</table>

</div>

A session between two enrolled machines is a TLS 1.3 session from end to end, inside a stream the relay carries. Each end checks the other's certificate against the organisation's root, the name it asked for, the certificate's expiry and the revocation list, and the serving end admits only the machines the organisation's access rules allow for that service. When the two ends can reach each other and neither has turned direct paths off, the same session moves to a direct UDP connection between them under the same certificates, and returns to the relay when that path fails.

## What is proven {#proven}

Two kinds of model are checked: the quick ones on every change to the source, all of them before each release. A symbolic model of each end-to-end path, checked with ProVerif, gives the attacker above every relay and the keys of a rogue enrolled machine, a revoked one and an expired one. State-machine models, checked with TLA+, cover enrolment, revocation, moving the issuer and the direct path. Each model also contains planted mistakes (skip the certificate check, accept a key from the relay, fall back to plain on the relay's word), and each mistake must make a proof fail.

<div class="table-wrap">

<table>
  <tr><th>Path</th><th>Proven against a hostile relay</th></tr>
  <tr><td>Session between enrolled machines, through the relay</td><td>The bytes a client sends reach only the service of the machine it named, and both ends agree on the session. A rogue, revoked or expired machine is refused at the client and at the service. Only machines the organisation's access rules allow for the service are admitted. An end the application sees as clean is the other end's clean close: a relay that cuts a session shows as a reset, never as a complete transfer. A group dial reaches only a service a machine of that group publishes. There is no downgrade to plain on the relay's word.</td></tr>
  <tr><td>The same session on a direct path</td><td>What the client sends on a direct connection reaches only the agent of that session; the two ends agree on both the session key and the direct connection's key; the agent binds a direct connection only to the session's own client; no other machine's certificate is taken, wherever the relay pointed the client. A group dial cannot be moved to another instance.</td></tr>
  <tr><td>Streams on a direct path</td><td>Bytes arrive in order, none is lost, and a stream goes only to the peer that proved the session, never to an address the relay chose. When the direct path dies, the relayed path carries the session on.</td></tr>
  <tr><td>Enrolment</td><td>Only names the issuer issued are accepted; tokens are single use and bound to their name; a revoked machine is refused, also after it tries to renew; a root rotation needs both recovery keys.</td></tr>
  <tr><td>Revocation</td><td>A bounded time after a revoke, no machine that verifies holds a session with the revoked machine, whatever revocation lists the relay delivered, an older list replayed included.</td></tr>
  <tr><td>Moving the issuer</td><td>The issuer key reaches only the new machine; the root key never leaves the owner's machine, also after the new machine is compromised.</td></tr>
  <tr><td>Capability addresses</td><td>Secrecy both ways; a session goes only to the key the address pins; admission needs the address's secret; a relay that sees an address's server key and its sessions cannot produce another address's pin; the direct path keeps the same pin.</td></tr>
</table>

</div>

TLS 1.3 and SSH are not proven again: each is taken as an authenticated channel to whoever holds the key the other end checked, as their published analyses show. What the models prove is how each end learns and checks the other's key.

### From the models to the code {#bindings}

A model is only as good as its match with the code. Every field a model binds (a name, a certificate, a token, a key), except one, has a binding test: it takes an honest message, changes that one field as a relay could, and requires the code to refuse it. The one without is a check inside the relay server, whose source is closed: it takes an organisation's status only under the root it keeps for that organisation. The state-machine models also check traces: the code's own tests record their steps, and every recorded step must be a step of the model.

## What is not proven or not protected {#not-proven}

- **Availability.** A hostile relay can delay, drop or refuse any session, and withhold a revocation list or a root rotation.
- **A stolen root, a hostile relay and another organisation.** Machines of an organisation that works with yours (a vendor or a customer) follow your root rotation, and only your two recovery keys together move them. If the root was stolen and the relay keeps the rotation from such a machine, the thief can keep signing with the stolen root and that machine goes on trusting it until the rotation's record reaches it another way: after a theft the owner sends the record file by hand and the other side takes it with `nfltr org partner FILE` ([Other organisations follow the rotation](/docs/guides/organisations#rotate-partners)). A root that was only lost or retired stops being trusted within 24 hours on a vendor's machine and on a customer's serving machine.
- **A delayed revocation.** Revocation takes effect in seconds when the update is delivered, within 10 minutes if a relay withholds it, and within 1 hour if a relay replays an older status (clients from v2.1.104; earlier clients up to 24 hours). A machine reads the revocation list and the organisation's status again on its own, and its access rules end 60 minutes after the issuer signed them.
- **First use.** The root's fingerprint and a machine's token are only as good as the way they reached the machine. A fingerprint read from anything the relay shows protects nothing.
- **A stolen issuer key**, within its groups, until its certificate ends after 30 days or the root rotates.
- **SSH host certificates** of a revoked machine, for plain `ssh` that is not run through `nfltr ssh`, until the certificate ends (at most 24 hours). `nfltr ssh` passes OpenSSH `StrictHostKeyChecking yes` and `RevokedHostKeys` with the machine's revocation list, so OpenSSH refuses a revoked machine's host key.
- **Share links against a hostile relay.** A relay can be issued a certificate for its own domain, so a share link is protected end to end only when the sharing machine holds a certificate of its own for the link's host name.
- **Model bounds.** Each state-machine model is checked for small constants (a few machines, a few messages, short certificate lives), and the direct-path model leaves revocation to the enrolment model, since a direct connection carries the same certificates.
- **Not modelled:** two agents on one machine serving the same organisation name; the keys of a capability address link two addresses that share a server key.

## Security fixes {#security-fixes}

Fixed in v2.1.104:

- **An old organisation status kept its rules for up to a day.** The issuer signs the organisation's status (access rules and revocations), and machines admit sessions by it. A relay that replayed an older, genuine status could keep a removed access rule working, or delay a machine revoke, for up to 24 hours. Access rules now end 1 hour after the issuer signed their status. Affected: nfltr v2.1.83 to v2.1.103.
- **A withheld member-log entry could let a branch drop entries.** A relay that withheld an administrator's member-log entries could lead a machine to accept a checkpoint on a branch without them. A checkpoint is now accepted only on the chain the machine follows. Affected: nfltr v2.1.103 (published briefly on 2026-12-02 and withdrawn within the hour).

## What every relay sees {#relay-sees}

<div class="table-wrap">

<table>
  <tr><th>The relay sees</th><th>The relay does not see</th></tr>
  <tr><td>The account, each machine's name and groups, which machine opens a session to which service, when, for how long, and how many bytes in each direction; each machine's address toward the relay, and its public UDP address when the machine asks the relay for it before a direct path; that a session asked for a direct path and when it fell back.</td><td>The bytes of an end-to-end encrypted session, on either path; the addresses the two ends exchange for a direct path (they travel inside the session's TLS); keys that stay on your machines.</td></tr>
  <tr><td>The plaintext of tunnels and sessions run with end-to-end encryption off, and of share links whose machine holds no certificate of its own for the link's host name.</td><td></td></tr>
</table>

</div>

On a direct path, each end learns the other's public address and port and its LAN addresses. Direct paths are on by default in organisation mode; `off` (`direct: false`, `--direct=off`) is the opt-out, and hides the machine's addresses from its peers. The addresses an end names are ones the other sends a few small packets to, 32 a minute at most. A private address counts only if the machine is in its network. There is one exception: where the relay itself is at a private address and sees the machine at one, another machine of the same organisation may name any private address but a link-local one, so an admitted machine can have such packets sent to other hosts of that private network.

## Revocation {#revocation}

Revoking a machine (`nfltr machines revoke <name>` where the issuer runs) publishes a new revocation list. The relay carries it to every machine, each end checks its open sessions against it, and the session with the revoked machine ends, on the relay or on a direct path. Once the new list has reached an end, that end refuses every new session with the revoked machine.

```evidence
Title: Evidence: a revoked machine's live session
Setup: The NAT lab: Linux containers (Docker) on one 16-core Linux build machine, November 16, 2026, the released v2.1.67 code, the relay built from it. Two client networks behind NAT routers (cone and cone, so a direct path forms), a private relay, the issuer in a container of its own. Each run enrols a fresh machine and holds a session that sends a line every 100 ms and reads its echo, then runs `nfltr machines revoke` where the issuer runs. The time is from just before the revoke to the session's end as the client reports it. Four variants, 20 runs each over two runs of the lab: the client revoked through the relay, the client revoked on a direct path, the serving machine revoked on a direct path, and a group-dialled direct session with its client revoked (p50 0.13 s, max 0.15 s).
Numbers: Through the relay: cut in 20 of 20 runs, p50 0.13 s, max 0.17 s. On a direct path, the client revoked: p50 0.12 s, max 0.17 s. On a direct path, the serving machine revoked: p50 0.13 s, max 0.17 s. Every new session after the revoke refused: 80 of 80 runs, the first new session already refused in each.
Reproduce: With the released binaries: enrol two machines as the [Organisations](/docs/guides/organisations) guide does, hold a `nfltr pipe` session open to a service of the other machine, run `nfltr machines revoke <name>` where the issuer runs, and time the session's end.
Limits: One machine's containers: the relay and both ends are a network bridge apart, so the time is the issuer's publication, the relay's push and each end's check, with no network distance; a real network adds the round trips from the issuer to the relay and from the relay to the end. A relay that withholds the push delays the cut until the end's own fresh read (see above). The build machine ran other jobs at the same time (load average 7 to 9 on 16 cores). Twenty runs per variant show no tail.
```

## Measured: direct and relayed sessions {#measured}

```evidence
Title: Evidence: the same session, direct and through the relay
Setup: The same NAT lab and machine as the revocation runs (Linux containers on one 16-core build machine, November 16, 2026, v2.1.67), the routers cone and cone. One end runs a perf sink, the other `nfltr perf` against it, end-to-end encrypted, 10 s per run, one upload session, once on a direct path and once through the relay, with the client's router unshaped and shaped to 50 Mbit/s. Five runs of each; the numbers are their medians. The round trip is timed on a second channel of the same session, idle before the upload and every 100 ms during it.
Numbers: Round trip, idle, p50: direct 0.66 ms, relayed 0.94 ms. Round trip under load on a 50 Mbit/s link, p50: direct 72 ms, relayed 88 ms. Throughput: direct 47.5 Mbit/s, relayed 47.6 Mbit/s. Bytes through the relay for a direct session: 11 kB of the 60.6 MB sent. Client CPU per MB at 50 Mbit/s: direct 23 ms, relayed 1.6 ms. <!-- nfltr-claim: evidence the NAT lab's perf campaign, 2026-11-16 -->
Reproduce: With the released binaries: with direct paths on (the default in organisation mode), serve a perf sink on one enrolled machine (`nfltr serve <name> --perf`) and run `nfltr perf <machine>/<name> --json` from the other, once with `--direct` and once with `--relayed`.
Limits: One machine's containers, so the unshaped round trip is a bridge's, with no network distance, and unshaped throughput is bound by the machine's CPU (a median of 1.6 Gbit/s on either path, varying from 1.4 to 2.5 Gbit/s with the other jobs it ran, load average 7 to 11 on 16 cores); on the shaped link both paths fill the link and the round trip under load is the router's queue. The CPU figures are at 50 Mbit/s: a direct path costs the client more CPU per byte: unshaped 5.0 against 1.9 ms per MB, and on macOS loopback 3.4 against 0.7 ms. A pair whose router maps each destination to a new port (symmetric) stays on the relay, as designed. Five runs are no distribution tail. <!-- nfltr-claim: evidence the NAT lab's perf campaign, 2026-11-16 -->
```

## Measured: an appliance in a customer's network {#appliance}

A vendor's appliance runs Postgres at a customer's site, behind the customer's NAT router, listening on its own loopback only. The vendor's support laptop, behind another NAT router, reaches it through the relay or on a direct path. One scripted run checks each claim by an exit code or a JSON event the commands print.

```evidence
Title: Evidence: a support laptop, an appliance's Postgres and the relay
Setup: Linux containers (Docker) on one 16-core Linux build machine, November 16, 2026, three runs at one commit, the relay built from it. The appliance (Postgres 17.6, listening on 127.0.0.1 only, and `nfltr up` serving it as `pg: {tcp: 5432, e2ee: true, direct: true}`, with only group support admitted to it) behind one NAT router, the support laptop behind another (both cone), a private relay, the issuer in a container of its own, and a third machine of the vendor's in group ops. Every machine enrols from a single-use code; the laptop runs `psql` through `nfltr forward`.
Numbers: In each of 3 runs: the appliance's only TCP listeners are on loopback; the machine outside group support is refused (exit 10); with `--direct` the session's path is direct 0.13 to 0.15 s after it began and the query answers; with `--direct=off` a 392 kB answer (a marker row 8000 times) comes through the relay, both sessions end-to-end encrypted by their open event; a capture on the relay's interface during that query holds about 406 kB from the appliance's router and 408 kB toward the laptop's, and the marker's bytes 0 times; `nfltr machines revoke` of the laptop ends its held direct `psql` session 0.07 to 0.10 s later, the first new session is refused (exit 10) and a new `psql` connection fails; `nfltr org status` verifies the issuer's log, which names the three enrolments and the revoke. A run takes about 70 s, 48 s of it building and starting the lab.
Reproduce: With the released binaries: enrol the appliance and the laptop as the [Organisations](/docs/guides/organisations) guide does, serve Postgres on the appliance with the `pg` line above in its `nfltr up` file, admit the laptop's group with `nfltr access allow support <appliance>/pg`, run `nfltr forward <machine>/pg --listen 127.0.0.1:15432 --direct --log-format json` on the laptop and `psql -h 127.0.0.1 -p 15432`; capture on the relay with `tcpdump` while it runs; then `nfltr machines revoke <laptop>` where the issuer runs and `nfltr org status` there.
Limits: One machine's containers, so the times have no network distance (a real network adds the round trips between the issuer, the relay and each end). The capture is the relay's network interface: the connections to the relay are TLS themselves, so the capture shows what an observer of the relay's network sees; that the relay process cannot read the session rests on the session's end-to-end encryption (its open event) and the models above, not on the capture. Three runs show no distribution tail. The build machine ran other jobs at the same time (load average 9 to 13 on 16 cores).
```

## Cryptography {#cryptography}

"Hybrid" means a classical key exchange and ML-KEM combined: the session key holds while either one holds. Only key exchanges are hybrid. Every signature is classical, so this table is no claim that nfltr resists a quantum attacker.

| Use | Algorithms | Kind |
|---|---|---|
| TLS 1.3 key exchange: a machine to the relay, and end to end between machines and to an end-to-end share | X25519MLKEM768 when both sides offer it, otherwise X25519 or P-256 (Go's `crypto/tls` defaults) | Hybrid when both sides offer it, otherwise classical |
| TLS 1.3 authentication: the certificates of those connections | Ed25519 and ECDSA P-256 | Classical |
| Embedded SSH server key exchange (`nfltr serve ssh --ssh`) | `mlkem768x25519-sha256` first, then `curve25519-sha256` and `diffie-hellman-group16-sha512` for older clients | Hybrid with OpenSSH 9.9 or later, otherwise classical |
| SSH host and user keys and certificates | Ed25519, ECDSA, RSA (SHA-2) | Classical |
| Organisation signatures: the root, issuers, machine certificates, revocation lists, access rules, the member log and its checkpoints | Ed25519 and ECDSA P-256 | Classical |
| Release signatures (`manifest.json`, checked by `install.sh` and `nfltr update`) | Ed25519 and ML-DSA-65, both required (`install.sh` checks ML-DSA-65 where OpenSSL 3.5 or later is installed) | Hybrid post-quantum |

## Release keys {#release-keys}

`install.sh` and `nfltr update` accept a release only when its manifest is signed by a key listed here. The same lines are built into the `nfltr` binary and written in `install.sh`; this page is a second place to read them, so compare the key in the `install.sh` you downloaded with this one.

```text
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDq3a7v6nW+bMbzk9Q6tPbsvQ8XxSPXrnpyNblFRns3t MCowBQYDK2VwAyEAOrdru/qdb5sxvOT1Dq09uy9DxfFI9euenI1uUVGeze0=
ml-dsa-65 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 not_after=2028-12-03
```

Ed25519 fingerprint (`ssh-keygen -lf`): `SHA256:9nGiGVDl9Ba6peyiq+vdT/AjC+XhRl8dlkUyPI5Lxrw`

The ML-DSA-65 key is valid until 2028-12-03 (`not_after`). Releases published before it was pinned carry no ML-DSA-65 signature, so `nfltr update` does not install them.

## Next {#next}

- [Organisations](/docs/guides/organisations): enrolment, groups, direct paths and revocation, step by step.
- [End-to-end encryption](/docs/features/end-to-end-encryption): each encrypted path and how to verify it.
