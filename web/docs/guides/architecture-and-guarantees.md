---
title: Architecture and Guarantees
head_title: Architecture and Guarantees — NFLTR Docs
description: "The architecture of nfltr, which layer gives which guarantee, the contract of each relay primitive, and a threat model: who can read what, keys, device compromise and local storage."
section: Guides
lead: "One page for what nfltr guarantees, which part guarantees it, and what it does not. Every guarantee is a rule the code enforces and a test protects; the [evidence](#evidence) section says how strong each kind of test is. Claims the sources do not support are listed under [Not guaranteed](#not-guaranteed) and [Known gaps](#known-gaps)."
---

***

## At a glance {#summary}

- **The relay carries traffic and decides nothing.** It derives identity from the credential, never from what a client says. With end-to-end encryption on, it sees who talks to whom, when and how much, not what. [Threat model](#threat-model).
- **Protocol, concurrency and cross-process state machines are checked with TLA+ before their code.** [Evidence](#evidence).
- **Your machines are the trust boundary.** Whoever holds a machine's key can act as that machine. [Trust boundaries](#trust).

The code is the source of truth. Each claim rests on nfltr's internal specification, which cites the code and the test for every rule. This page states their rules in plain words; the specification is available on request (oss@nfltr.xyz). link, the data-plane library, is open source (Apache-2.0).

## Architecture {#architecture}

```text
+------------------------+                +------------------------+
| MACHINE  nfltr         |                | MACHINE  nfltr         |
|  serve, up, http   |                |  pipe, cp, ... |
+-----------|------------+                +-----------|------------+
            | outgoing connection                     | outgoing connection
            v                                         v
+----------------------------------------------------------+
| RELAY  nfltr.xyz or your own relay                       |
|  routes frames by agent id, checks machine certificates,|
|  lists connected agents (presence), mailboxes            |
+----------------------------------------------------------+
 data plane between machines: link, multiplexed sessions
 with per-session flow control (tunnels, TCP)
```

- **Machine.** A computer enrolled with its own certificate, running the `nfltr` client: it serves local services and connects to services of other machines. It connects out, so it needs no open port.
- **Relay.** Transport and directory. It routes frames between authenticated agents of one account. It also stores mailboxes and answers presence queries.
- **link.** The data-plane library under tunnels and TCP sessions. It multiplexes sessions over one connection with per-session flow control.

## Which layer guarantees what {#layers}

Two layers give guarantees. A guarantee of a lower layer is not a promise of a higher one: link says nothing about the relay's routing.

### link: the data-plane library

link multiplexes sessions over one connection that the caller dials and secures. It imports only the Go standard library. The wire format is version 2.

- A slow or stuck reader stalls only its own session. Each side announces a window per session and a sender may have at most that much unacknowledged.
- A dead peer surfaces as an error on every session with it, on both ends, within `Interval + Timeout` of its last frame (4.5 s to 60 s by preset, 15 s by default).
- `io.EOF` means the peer ended its writes on purpose. Any other cut reads an error.
- Bytes of one session arrive in order and intact.
- The wire is held byte for byte by test vectors and a recorded session. A change is a new version negotiated in the hello.

### The relay

- Identity comes from the credential, never from client metadata. The derived agent id overwrites any client-supplied one.
- A frame routes only between agents of one account (the source's key namespace or an agent of its owner). A refusal looks like a missing target.
- After an agent's drain is acked, no new call reaches it. Calls to a draining or departed id get `Unavailable` and are not delivered.
- Mailbox and presence contracts: see [Contracts per primitive](#primitives).
- A relay restart ends no running agent. Registrations are not kept, so every client redials under the same instance id and the relay treats it as a reconnect.

## Production guarantees and other evidence {#evidence}

A guarantee here is a rule the code enforces and a check protects. How strong the check is differs. This table keeps the kinds apart.

<div class="table-wrap">

<table>
  <tr><th>Kind of evidence</th><th>What it shows</th><th>What it does not show</th></tr>
  <tr><td><strong>Unit and contract tests</strong>, run on every change. Examples: the mailbox contract tests.</td><td>The rule holds in the tested cases.</td><td>Behaviour under a real network or a real fleet.</td></tr>
  <tr><td><strong>TLA+ model checking.</strong> The state machines of link and the relay are TLA+ specs, checked with TLC before their code and on every push. Every past bug in an area is a mutant the checker must catch, and steps recorded by the Go tests are checked against the specs. <a href="/blog/what-tla-plus-found-in-nfltr">What TLA+ found in nfltr</a>.</td><td>Every reachable state of the checked configurations keeps the invariants, and the recorded runs of the code match the spec.</td><td>Configurations larger than the ones checked, and code paths no recorded run takes.</td></tr>
  <tr><td><strong>Chaos lab.</strong> Experiments kill relays, partition and delay the network, and skew clocks. Shared steady-state probes check the result.</td><td>Real relays under network faults.</td><td>There is no general unit-level clock-skew test.</td></tr>
  <tr><td><strong>link fuzzing and soak.</strong> Decoders are fuzzed (4.85 hours in total, no crasher in the library). Soaks under faults ran 2.89 hours on macOS and Linux CI with leak and integrity checks.</td><td>The wire decoders and sessions survived what was run.</td><td>The project's own target for both is 24 hours. It has not been met.</td></tr>
</table>

</div>

Missing from this evidence:

- **No production history on your own relay.** It is a beta. A smoke test covers its feature matrix and restart. It has one process and no failover.

## Trust boundaries {#trust}

Who trusts whom, and what each party can do if it misbehaves.

<div class="table-wrap">

<table>
  <tr><th>Party</th><th>Trusted to</th><th>Not trusted to</th><th>Control</th></tr>
  <tr><td><strong>Relay</strong></td><td>Authenticate machines, route frames inside an account, hold mailboxes and presence.</td><td>Read content, decide, or vouch for a peer's key.</td><td>Organisation sessions (<code>nfltr pipe</code>, <code>cp</code>, <code>forward</code> with <code>--e2ee</code>) and end-to-end HTTP tunnels are encrypted between the two machines.</td></tr>
</table>

</div>

## Contracts per primitive {#primitives}

Each contract states the guarantee, the bound and the failure. Where the sources give no rule, the row says so.

### Streams (link sessions) {#streams}

<div class="table-wrap">

<table>
  <tr><th>Question</th><th>Contract</th></tr>
  <tr><td><strong>Backpressure</strong></td><td>Each side announces a per-session window (128 KiB to 1 GiB). A sender may have at most the peer's window unacknowledged. The receiver returns credit as bytes leave its buffer. A slow reader stalls only its own session.</td></tr>
  <tr><td><strong>Ordering</strong></td><td>Bytes of one session arrive in order. There is no ordering between sessions.</td></tr>
  <tr><td><strong>Cancellation</strong></td><td><code>Reset</code> ends a session and the peer reads an error. <code>CloseWrite</code> half-closes: the peer reads <code>io.EOF</code> and can still write. <code>Abort</code> reaches the far end through every hop as a typed code. Deadlines are each side's own; link carries none from hop to hop.</td></tr>
  <tr><td><strong>Termination</strong></td><td><code>io.EOF</code> is a deliberate end. A reset, a closed connection, a dead peer or a drain deadline reads an error that is not <code>io.EOF</code>. After a go-away, no new sessions open; open ones run to their end.</td></tr>
  <tr><td><strong>Dead peer</strong></td><td>Detected within <code>Interval + Timeout</code>. Idle connections cost a few bytes.</td></tr>
  <tr><td><strong>Limits</strong></td><td>Sessions per connection are bounded by the peer's announced maximum. An open past it ends the connection (<code>ErrFull</code>). A data payload is at most 1 MiB per frame.</td></tr>
  <tr><td><strong>HTTP through the relay</strong></td><td>A client that opts in has at most 4 response chunks and 4 upload chunks in flight per transaction. Any exit before the end sends a cancel frame. Clients that do not opt in get bodies whole.</td></tr>
  <tr><td><strong>A2A streams</strong></td><td>When an agent's connection ends, every pending call ends with <code>ErrConnectionClosed</code> (gRPC <code>Unavailable</code>, retryable), never <code>io.EOF</code>.</td></tr>
</table>

</div>

Not specified in the sources: a fairness guarantee between sessions beyond "every session keeps getting its turn", and any end-to-end encryption in link itself. link does no encryption. Confidentiality needs TLS or an encrypted payload inside the session.

### Mailbox {#mailbox}

A mailbox is a named, ordered queue of opaque envelopes owned by one account. Only the owner's principals append, pull or acknowledge. The relay does not read payloads.

<div class="table-wrap">

<table>
  <tr><th>Question</th><th>Contract</th></tr>
  <tr><td><strong>Delivery</strong></td><td>At least once. A pull never acknowledges. An envelope has a relay-assigned increasing <code>seq</code>.</td></tr>
  <tr><td><strong>Lost acknowledgement</strong></td><td>The envelope is returned again with a higher <code>delivery_count</code>. The reader dedups by <code>seq</code>. An ack removes every envelope up to and including <code>through_seq</code>.</td></tr>
  <tr><td><strong>Consumer gone</strong></td><td>Envelopes stay until acknowledged or expired. A reader that is away loses nothing before expiry. A full mailbox refuses the append with <code>MAILBOX_FULL</code>.</td></tr>
  <tr><td><strong>Expiry</strong></td><td>A time-to-live up to 7 days. Unset or 0 means 7 days. After <code>expires_at</code> the relay drops the envelope, and a pull returns only unexpired ones.</td></tr>
  <tr><td><strong>Duplicates from the sender</strong></td><td>The same <code>idempotency_key</code> from the same sender within 24 hours returns the first <code>seq</code> with <code>duplicate = true</code> and stores nothing. At most 1000 keys are remembered per mailbox.</td></tr>
  <tr><td><strong>Limits</strong></td><td>Payload 1 MiB. 500 envelopes and 8 MiB per mailbox. 64 MiB and 256 mailboxes per account. A pull returns at most 100 and waits at most 25 s.</td></tr>
  <tr><td><strong>Webhooks</strong></td><td>A POST is at most 64 KiB and 600 per minute. Refusals are counted (<code>dropped_rate_limited</code>, <code>dropped_mailbox_full</code>, <code>rejected_too_large</code>) and the next envelope carries <code>dropped_before</code>.</td></tr>
  <tr><td><strong>Your own relay (beta)</strong></td><td>Mailboxes and webhooks are kept in the relay's data directory. A restart keeps them, with their unacknowledged envelopes.</td></tr>
</table>

</div>

### Presence {#presence}

Presence lists the connected agents an account may reach, with their labels, and a change feed.

<div class="table-wrap">

<table>
  <tr><th>Question</th><th>Contract</th></tr>
  <tr><td><strong>What it is</strong></td><td>A snapshot of connected agents plus a cursor taken before the snapshot. Watching from that cursor misses nothing.</td></tr>
  <tr><td><strong>Staleness</strong></td><td>An agent counts as connected until the relay ends its stream. Heartbeats run every 15 s. With heartbeat checks on, the relay ends a session that sent no frame for 45 s. Its reaper evicts agents idle for more than 180 s (it scans every 60 s). A frozen process can stay listed until then.</td></tr>
  <tr><td><strong>A listed agent may be dead</strong></td><td>A call to a frozen but listed agent is answered <code>NotFound</code> before acceptance, so nothing ran.</td></tr>
  <tr><td><strong>Feed</strong></td><td><code>Watch</code> is a long poll that waits at most 25 s and returns at most 256 events, oldest first. The <code>revision</code> orders events within one relay process.</td></tr>
  <tr><td><strong>Cursor reset</strong></td><td>If the cursor is older than the relay's history, or from another relay process, the response sets <code>reset</code>. Changes may be missing. The client must list again.</td></tr>
  <tr><td><strong>Several relay replicas</strong></td><td>When the replicas cannot share state, a replica's feed shows only its own agents.</td></tr>
  <tr><td><strong>Labels</strong></td><td>Labels are advertised data. The relay filters on exact values and never interprets keys. Labels set by the operator at connect cannot be changed by <code>UpdateLabels</code>.</td></tr>
</table>

</div>

### Typed errors {#errors}

Clients branch on a machine-readable reason, never on message text.

<div class="table-wrap">

<table>
  <tr><th>Class</th><th>Meaning</th><th>Examples</th></tr>
  <tr><td><strong>Transient</strong></td><td>The sources mark the error retryable. The same call may succeed later.</td><td>Relay errors <code>AGENT_OFFLINE</code>, <code>RELAY_STARTING</code> and <code>DIRECTORY_UNAVAILABLE</code> (marked retryable), <code>RELAY_DRAINING</code> (carries a retry hint). link: <code>ErrGoAway</code> (open on another connection; <code>Pool</code> and <code>Node</code> do), <code>ErrConnClosed</code> (open a new session).</td></tr>
  <tr><td><strong>Permanent</strong></td><td>The call is refused or wrong, and the sources mark no retry. Change the request or the setup.</td><td><code>UNAUTHENTICATED</code>, <code>LIMIT_EXCEEDED</code>, <code>INVALID_ARGUMENT</code>. A replaced session (<code>FailedPrecondition</code>) is final.</td></tr>
</table>

</div>

Rules that protect the classes:

- A client redials on every error except a closed fatal list (identity refused, version refused, invalid configuration, session replaced, own context cancelled). Error text is never consulted.

The full list is generated from code: the `ErrorReason` enum in the relay protocol.

## Threat model {#threat-model}

Scope: the hosted relay at nfltr.xyz, your own relay (beta), the `nfltr` command and the dashboard. The full model, with a table per boundary, is internal; this section summarizes it.

### Who can read your traffic, and what the relay sees {#readers}


What the relay always sees: the account, agent ids, labels, which machine connects to which, when, frame sizes and timing. For tunnels, it sees the traffic of ordinary HTTP tunnels and shares (TLS ends at the relay) and raw TCP bytes. It does not see end-to-end TLS passthrough content.

Organisation sessions (`nfltr pipe`, `cp`, `forward` with `--e2ee`) are TLS between the two machines with their machine certificates: the relay sees the two machines, the service, sizes and timing, not the bytes. [End-to-end encryption](/docs/features/end-to-end-encryption) has the details.

### Key management and revocation {#keys}

<div class="table-wrap">

<table>
  <tr><th>Key</th><th>Where it lives</th><th>Revocation or rotation</th></tr>
  <tr><td><strong>Machine key and certificate</strong></td><td>The key is made on the machine (<code>machine.key</code>, mode 0600, beside the config) and never leaves it; the relay signs a certificate for it that lasts 24 hours and renews itself.</td><td><code>nfltr machines revoke</code> ends the streams the machine opened with <code>Unauthenticated</code> and refuses its renewals; a machine that was off renews its certificate when it connects again, up to 90 days after it ended, and enrols again after that.</td></tr>
  <tr><td><strong>Dashboard session</strong></td><td>A signed cookie naming a server-side session, 24 hours by default.</td><td>Logout or removing the account from the relay's access rules ends it. A dashboard WebSocket or event stream ends within 30 seconds of logout; a browse WebSocket the relay serves itself stays open until it closes.</td></tr>
  <tr><td><strong>Webhook secret</strong></td><td>A bearer secret is hashed at the relay. A GitHub secret is derived from the relay's seal key.</td><td><code>DELETE /api/v1/webhooks/&lt;id&gt;</code> removes the hook. Rotating the seal key means re-creating every GitHub hook.</td></tr>
  <tr><td><strong>Your own relay's machine CA and TLS certificate</strong></td><td>Its data directory. Clients pin the TLS certificate or trust a CA.</td><td>Stop the relay, delete its <code>machine-ca/</code>, <code>machines</code> and <code>admin-enrol-code</code> (a new machine CA) or its <code>tls/</code> directory (a new TLS certificate), start it and repeat the client step on each machine, with a new code after a new CA. Certificate files you provide can be replaced in place: the relay serves the new pair within about 10 seconds, without a restart. A machine enrolled without <code>--account</code> is its own account.</td></tr>
  <tr><td><strong>Release signing key</strong></td><td>Held outside the repository; the public keys are embedded in <code>install.sh</code> and <code>nfltr update</code>.</td><td>The installer verifies the signature before the checksum.</td></tr>
</table>

</div>

### Device compromise {#device-compromise}

<div class="table-wrap">

<table>
  <tr><th>What is compromised</th><th>What an attacker gets</th><th>What limits it</th></tr>
  <tr><td><strong>A machine, and its machine key</strong></td><td>The key acts as that machine, inside its account and what the access rules allow it. It can pick its own agent id under the machine. There is no per-service credential.</td><td>Revoke the machine (<code>nfltr machines revoke</code>).</td></tr>
  <tr><td><strong>The relay</strong></td><td>It can deny service, drop or delay frames, observe metadata and route frames inside an account. It could serve a tampered <code>install.sh</code>.</td><td>Release signature checks in <code>install.sh</code> and <code>nfltr update</code>. End-to-end TLS inside sessions.</td></tr>
</table>

</div>

### What persists locally {#persistence}

<div class="table-wrap">

<table>
  <tr><th>Where</th><th>What</th><th>How long</th></tr>
  <tr><td>Relay (hosted)</td><td>Accounts, key hashes, machine records, mailbox envelopes until acked or expired, weekly activity, page-visit counts, contact messages, service logs, daily database backups.</td><td>Contact messages 180 days. Mailbox envelopes at most 7 days. Retention of the others is not confirmed in the sources.</td></tr>
  <tr><td>Your own relay</td><td>A data directory with its machine CA, machines file, TLS certificate and file-backed stores.</td><td>Yours. A data directory readable by group or others is refused.</td></tr>
</table>

</div>

## Not guaranteed {#not-guaranteed}

- **Availability of one relay.** nfltr.xyz runs as a single relay host. A deploy or restart interrupts traffic through it until it is back; agents reconnect by themselves once it is back, within 12 seconds in the own-relay restart check. Your own relay is one process with no failover.
- **Delivery by the relay when it is hostile.** It can drop or delay frames. It can always deny service.
- **Ordering between sessions or mailboxes.** Order is per session and per mailbox `seq`.
- **Clock-independent timing in all cases.** Leases and bounds use durations. There is no general unit-level clock-skew test.

## Known gaps {#known-gaps}

These are open findings and claims the sources do not support. They are listed so you do not assume them.

- **No per-service credential.** A machine key can pick its own agent id under its machine.
- **Open findings of the security audit**: `trust_loopback` behind a same-host reverse proxy that adds no forwarding header, relay-served browse WebSockets not rechecked after logout, and minor items.
- **Hosted retention and backups.** On nfltr.xyz the relay's databases are backed up daily and the backups deleted after 30 days; there are no disk snapshots. Server logs are kept 30 days. Weekly activity rows are to be kept 13 months, but nothing deletes them yet.
- **link's own targets.** 24 hours of cumulative fuzzing and soak are targets, not results. The API is pre-1.0.
- **Your own relay (beta).** There is no dashboard; `--tls-auto` keeps a public certificate for the relay's own name; share links need a domain of yours and a wildcard certificate on the machine that shares; it has one process.
- **Authorization is per account and by access rules.** The relay authenticates the machine, not the person: a machine reaches the services its access rules allow (in an organisation, the rules signed with `nfltr access allow`; without one, the dashboard's Access page).

## Sources {#sources}

Each claim above is a rule of nfltr's internal specification. The specification cites the code that enforces each rule and the test that protects it, and a check fails the build when a cited file or symbol no longer exists. nfltr's code, the relay server, the specification, the security audit and the threat model are not published, so this page states their rules instead of linking them; the specification is available on request (oss@nfltr.xyz). What is published:

- The [CLI reference](/docs/cli), every command and flag named here.
- [End-to-end encryption](/docs/features/end-to-end-encryption): what the relay can and cannot read.
- Protocol packages named on this page: `nfltr.mailbox.v1`, `nfltr.presence.v1` and the `ErrorReason` enum of the relay protocol; link's wire format and its `peerlink` contract.

## Next {#next}

- [Run Your Own Relay (Beta)](/docs/guides/own-relay): step by step.
- [Organisations](/docs/guides/organisations): machine identity and groups.
