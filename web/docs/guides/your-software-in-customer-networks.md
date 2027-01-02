---
title: Your software in your customers' networks
head_title: Your Software in Your Customers' Networks | NFLTR
description: "For vendors whose software runs inside customer networks: your engineer reaches one service on a customer's machine for a time the customer approves, the customer can end it and keeps the record, and your component reaches your cloud through the connect sidecar. With a runnable example, measurements, and where nfltr is not a fit."
section: Guides
lead: "Your product has a piece that runs at the customer's site: a sensor, a collector, a gateway or an agent. When it needs your engineer, the customer decides: which service on which machine, for how long, and when it ends. This page shows that visit with a runnable example, then the component's own connection to your cloud, measured, and where nfltr does not help."
---

***

## The problem {#problem}

Vendors with a component inside customer networks tend to fall into a few shapes. We read the public deployment, firewall and network-requirements guides of such vendors; these are the shapes they describe:

- **An OT or industrial security sensor vendor.** A sensor sits in a plant's network and sends what it sees to the vendor's cloud console. The plant lets it out only through a proxy in its DMZ. Operators also need the sensor's web UI or a shell, and the vendor needs a remote-support path into the plant.
- **A network or infrastructure monitoring vendor.** A collector runs as a VM at each customer and keeps one TLS connection to the vendor's cloud. The customer's firewall team is handed a list of wildcard cloud domains or IP ranges that change, and an exemption from TLS inspection.
- **An industrial IoT gateway maker.** Gateways sit behind the customer's NAT or on a cellular link, push telemetry, and the vendor's engineers need remote access to the machines behind them, usually through a VPN server or a cloud service the vendor runs for that alone.

Across these shapes, the data path to the cloud is already outbound only; nobody asks a customer to open an inbound port for telemetry. What each vendor builds and runs on top of it is:

- **The client side**, in every language and platform it ships: TLS with its own CA or pinned certificates, HTTP proxy support with authentication, keepalives that survive NATs, reconnect with backoff, certificate rotation.
- **The cloud side**: public endpoints, load balancers and DNS names per region, a CA and its renewals, published IP ranges kept stable for customers' allow-lists.
- **The way back in**: reaching one component by name for a command, a support session or the device's UI. This is often a second product with its own tunnels or VPN servers.
- **Every customer's firewall ticket**: the allow-list, the proxy settings, the TLS-inspection exemption, and the back-and-forth whenever an endpoint changes.

## A support visit, on the customer's terms {#visit}

The customer and you are two [organisations](/docs/guides/organisations), each with its own root key. Neither holds a key of the other, and the relay holds none. The customer's machine shares one service by name, for example `site-1/console`; the service listens on a loopback address, and the machine dials out to the relay.

1. **The customer sends you an invite** (`nfltr access invite site-1/console`): one code naming its organisation, the machine and service, and who approves (its owner unless it names another person), signed by its root and valid for 24 hours unless it says otherwise. Its root names that person approver of the service if it has none. The serving machine checks every grant against the approvers the root names, so a grant signed by anyone else admits nobody. The invite grants nothing. [Set it up, once](#setup) has the commands that come before it, and [Before the first invite](#customer) what the customer decides first.
2. **Your engineer asks** with the invite, a duration and a reason. A forged, altered or expired invite is refused on your engineer's machine before anything is sent.
3. **The customer's approver sees the request** (your organisation, the service, the duration, the reason) and approves it. The grant is for exactly what was asked: neither the approver nor anyone else can widen or lengthen it. It also ends no later than the certificate of the machine that approved it, a day at most, and `approve` says when before it asks. That is on purpose: once the customer revokes a stolen or lost approver machine, nothing it approved outlives its last certificate, even on a machine that has not heard of the revoke. For a longer job, your engineer asks again and the customer approves again.
4. **Your engineer's sessions to that service are admitted while the grant lasts.** Another service of the same machine, or another machine, is refused.
5. **It ends at its time**, and the serving machine ends a session that is open then. The customer can end it sooner with one command, and a session open at that moment ends too.
6. **The customer's machines keep the record of every session**: when, which service, from which machine, under which grant, who approved it, your organisation, the bytes each way and how it ended.

### Set it up, once {#setup}

Four machines take part: yours (`vendor`) and your engineer's (`eng-1`), the customer's (`customer`) and the one with the service (`site-1`). Each side makes an organisation of its own: a list of its machines and rules, signed by a root key that stays on the machine that made it, under a passphrase you choose there. Install nfltr on each:

```bash {run skip="installs the released nfltr"}
$ curl -fsSL https://nfltr.xyz/install.sh | sh
```

The steps below use a relay you run, on a Linux machine all four can reach. On nfltr.xyz there is no relay to start and there are no relay codes: `nfltr login` on `vendor` and on `customer`, each with its own account, signs in and makes the organisation, and one `nfltr machines add` with one `nfltr join` brings in `eng-1` and `site-1`.

**The relay.** Install it and start it under the name or address the machines reach it by ([Run your own relay](/docs/guides/own-relay) has the firewall, your own certificate and the service that keeps it running):

```bash {run skip="installs the released nfltr and keeps running"}
$ curl -fsSL https://nfltr.xyz/install.sh | sh -s -- --with relay
$ nfltr relay serve --data-dir ~/nfltr-relay --tls-self-signed --tls-name relay.example.com
```

In a second terminal there, print the first machine's code, which works once:

```bash {run skip="needs two organisations on one relay" demo="vendor-access relay"}
$ nfltr relay machines code --data-dir ~/nfltr-relay --code-file ~/nfltr-relay/admin-enrol-code
```

**Your side.** On `vendor`, paste that code. `nfltr join` asks for the machine's name and a passphrase, makes your organisation, and says where its two recovery keys are: move them off the machine. Then make your engineer's code:

```bash {run skip="needs two organisations on one relay" demo="vendor-access vendor"}
$ nfltr join
$ nfltr machines add eng-1
```

On `eng-1`, paste it:

```bash {run skip="needs two organisations on one relay" demo="vendor-access engineer"}
$ nfltr join
```

**The customer's side.** On the relay, make a code that starts an account for the customer, and send it to them:

```bash {run skip="needs two organisations on one relay" demo="vendor-access relay"}
$ nfltr relay machines code --data-dir ~/nfltr-relay --name customer
```

On `customer`, paste it. It makes the customer's organisation as above:

```bash {run skip="needs two organisations on one relay" demo="vendor-access customer"}
$ nfltr join
```

Then, on the relay again, make the code that puts `site-1` in the customer's account:

```bash {run skip="needs two organisations on one relay" demo="vendor-access relay"}
$ nfltr relay machines code --data-dir ~/nfltr-relay --name site-1 --account customer
```

On `site-1`, paste it:

```bash {run skip="needs two organisations on one relay" demo="vendor-access site-1"}
$ nfltr join
```

`site-1` is now known to the relay, and not yet to the customer's organisation. On `customer`, make the code that lets it in (the command names the relay's step, which you have just done), and paste that on `site-1`:

```bash {run skip="needs two organisations on one relay" demo="vendor-access customer"}
$ nfltr machines add site-1
```

```bash {run skip="needs two organisations on one relay" demo="vendor-access site-1"}
$ nfltr join
```

### The visit, command by command {#commands}

On the customer's machine `site-1`, share the service (it listens on port 7001 there):

```bash {run skip="needs two organisations on one relay" demo="vendor-access site-1"}
$ nfltr serve console --forward localhost:7001
```

On the customer's own machine, the organisation's root, make the invite and send it to your engineer (`--approver ana@customer.example` names an approver other than the owner):

```bash {run skip="needs two organisations on one relay" demo="vendor-access customer"}
$ nfltr access invite site-1/console
```

On your engineer's machine, ask:

```bash {run skip="needs two organisations on one relay" demo="vendor-access engineer"}
$ nfltr access request <the customer's invite> --for 30m --reason TICKET-4821
```

Until the customer answers, `nfltr access grants` on your engineer's machine lists the request as waiting on its approver, since when, and the command they run. A session opened too early says the same.

The customer looks and approves. `nfltr access grants` shows the organisation id the request comes from: compare it with the one you gave the customer by phone or in the contract (`nfltr org status` on your owner's machine prints it on its first line):

```bash {run skip="needs two organisations on one relay" demo="vendor-access customer"}
$ nfltr access grants
$ nfltr access approve <request>
```

Your engineer works, with the customer's organisation id, which the request printed in the command to run:

```bash {run skip="needs two organisations on one relay" demo="vendor-access engineer"}
$ nfltr pipe --org <their organisation id> site-1/console
```

`pipe` is one raw connection in the terminal. For a web page, or any program that takes an address, open a port on your engineer's machine and point the browser at `http://127.0.0.1:8001`:

```bash {run skip="needs two organisations on one relay" demo="vendor-access engineer"}
$ nfltr forward --org <their organisation id> site-1/console --listen 127.0.0.1:8001
```

The customer ends it early, and reads the record (a machine sends it at most every 30 seconds, so a session shows up to 30 seconds after it ends):

```bash {run skip="needs two organisations on one relay" demo="vendor-access customer"}
$ nfltr access revoke <grant>
$ nfltr access log
```

Your engineer gives it back early, or takes back a request made by mistake, with the request's id on the machine that asked:

```bash {run skip="needs two organisations on one relay"}
$ nfltr access revoke <request>
```

That machine stops using the grant at once, and the customer's issuer ends what is still open on it. If the customer's issuer is off, the command says so: until it runs again, their approver ends it with the same command.

After a revoke or the grant's end, your engineer's `nfltr` says so and prints the command that asks again. The next visit is a new request, with the same invite while it lasts, and the customer approves it as before (after that, ask by name: `nfltr access request site-1/console --org <their organisation id>`):

```bash {run skip="needs two organisations on one relay" demo="vendor-again engineer"}
$ nfltr access request <the customer's invite> --for 30m --reason TICKET-4822
```

```bash {run skip="needs two organisations on one relay" demo="vendor-again customer"}
$ nfltr access approve <request>
```

```bash {run skip="needs two organisations on one relay" demo="vendor-again engineer"}
$ nfltr pipe --org <their organisation id> site-1/console
```

A name without `--org` is always a machine of your engineer's own organisation, whatever grants their machine holds: `nfltr ssh db-1/ssh` reaches your own `db-1`, also when a customer has a `db-1` and granted its ssh. A name that only a customer's grant covers is refused, and the refusal prints the command with `--org`. `nfltr ssh`, `forward`, `cp` and `perf` take `--org` too, and a `connect:` mapping of `nfltr up` takes `org:`.

Sessions under a grant are end to end encrypted between the two machines ([below](#e2ee)). [Time-limited access](/docs/guides/organisations#grants) in the organisations guide has every rule a serving machine applies to a grant.

### When nobody needs to approve it {#pass}

Often the person at the customer who runs the product is the one who wants your engineer in, and may decide that alone. They can then pass on their own access. It takes about as many commands as the visit above, but no approver, and your engineer may hand it to a colleague if the customer says so. The customer's owner allows it once for the service:

```bash {run skip="needs two organisations on one relay"}
$ nfltr access allow ana@customer.example site-1/console --pass-on 2 --outside
```

Your engineer prints the key of their machine with `nfltr access key` and sends the line. Ana calls them, compares the code, and sends back the line her nfltr prints; your engineer takes it and works as above, with `--org`:

```bash {run skip="needs two organisations on one relay"}
eng$ nfltr access key
ana$ nfltr access pass site-1/console <the engineer's key> --for 4h --more 1
eng$ nfltr access take <the line Ana sent>
eng$ nfltr pipe --org <their organisation id> site-1/console
```

The record names Ana, your engineer and the colleague. Ana ends all of it with `nfltr access revoke`, also in the middle of a session. Use the visit above when the customer wants an approver's decision each time, or a reason on record. Both sides need v2.1.148. [Pass access on](/docs/guides/organisations#pass-on-outside) has every rule.

### Before the first invite: the customer's side {#customer}

The customer needs an organisation of its own with the serving machine in it ([the commands](#setup)). Six things matter before a vendor is let in:

- **Who approves.** A person does, on the machine they joined the organisation with (the owner: the machine that made it). A [passkey](/docs/guides/organisations#passkey) approves requests of the customer's own people, for the whole time asked; it approves no request of yours, only denies it or revokes its grant. A machine added with a code or a token, the machine that shares the service included, approves nothing, whoever added it, unless its code named that power (`nfltr machines add NAME --may approve`): `nfltr access approve` there is refused and names where to approve. Without `--approver` the approver is the owner. To name another person, with a machine of their own: `nfltr people invite ana@customer.example`, and once `nfltr people list` shows them with a machine, `nfltr access invite site-1/console --approver ana@customer.example`. The name is not checked against the people who joined, so a mistyped one leaves nobody who can approve.
- **Who adds the serving machine.** A member who is no admin, from their own machine (`nfltr machines add site-1`). A plain code's machine approves nothing, adds no machine and revokes no machine but itself, whoever made the code (`--may manage-own` would let it revoke that person's other machines: leave it out for a serving machine).
- **What the service gives.** Share one program's port, not a shell of the user nfltr runs as. That user can read the machine's nfltr key, and so can a shell `nfltr serve ssh --ssh` opens. For a shell, share the machine's own SSH server (`nfltr serve console --forward localhost:22`) and give the vendor an operating system account that cannot read the nfltr user's files, or start the program with [`nfltr exec-guard`](#agent).
- **Where the organisation lives.** Make it on a machine that stays on. Its service must run for a revoke to be published and for the record to arrive, and [moving it later](/docs/guides/organisations#move) has a limit today.
- **What a root rotation changes.** Either side can replace its root (`nfltr org rotate`, after the root is lost or stolen), and the other side's machines [follow it by themselves](/docs/guides/organisations#rotate-partners). When you rotate, the customer's grants to your engineers carry over; open sessions end and your engineer opens them again. When the customer rotates, the grants its old root signed end and your engineer asks again, by the customer's organisation id (`nfltr access request site-1/console --org <their organisation id>`): `nfltr access invite` is still refused after a rotation. An engineer you removed stays removed across your rotation.
- **The limit of that.** If a root was stolen and the relay is hostile, a machine of the other side that the relay keeps the rotation from goes on trusting the stolen root until the rotation's record reaches it another way. So after a theft, the owner of the rotated root sends the record file (`rotation.json`, whose path `nfltr org rotate` prints) to the other side by hand, and a person there takes it on each of their machines with `nfltr org partner FILE`, with no relay. A root that was only lost or retired stops being trusted within 24 hours on your machines and on the customer's serving machine, even if the relay withholds the rotation.

### Run it {#example}

The [`vendor-access` example](https://github.com/nfltr/vendor-access) is one script that runs this visit on one computer with the released `nfltr`: two organisations, a relay you run on loopback, a 30 minute grant on one service, a revoke while a session is open, a second grant left to end by itself, and the customer's record at the end. It prints each command and exits non-zero unless every check holds. A transcript and a terminal recording of one run are beside it.

```evidence
Title: Evidence: the visit, run by the example's script
Setup: The example's `demo.sh` with the released nfltr and nfltr-relay v2.1.123, a relay on loopback, four machines as directories on one computer; one run on December 23, 2026, the one its transcript records.
Numbers: With no grant the engineer's session was refused. On the grant it reached the service. The customer's revoke ended the open session 0.0 s after the command returned (the script fails above 30 s), and the next session was refused. A 20 s grant ended the open session 19.6 s after its approval, and the next session was refused. The customer's access log held the three sessions, each with its grant, its approver and the vendor's organisation.
Reproduce: (a) `./demo.sh` in a clone of [the example](https://github.com/nfltr/vendor-access), with `nfltr` and `nfltr-relay` v2.1.123 or later installed. (b) Our checks: the example's `test.sh`, and rows 21 and 21b of nfltr's access demo (`make smoke-test-demo` in nfltr's repository).
Limits: One computer and one relay, so no network distance and no relay that delays a revocation; the [organisations guide](/docs/guides/organisations) gives the bounds when a relay withholds one.
```

### An agent in the session {#agent}

A service can be a program that `nfltr up` starts for each session (`exec:`), such as a shell or a coding agent your engineer drives. Such a program runs as the user of `nfltr up` and can read that user's files, the machine's nfltr key among them. Run it as a separate user: put `sudo -n -u <user> -- nfltr exec-guard` at the start of its argv and give the serving user one sudoers line for it. That user cannot read the key, the session is admitted and recorded as before, and the user's processes end with the session. The example's README has the service line; nfltr's access demo checks this on Linux (rows 28b and 28c). The separate user still has whatever the operating system gives any local user.

### Where the relay runs {#relay}

A pilot between two companies starts with [a relay one of them runs](/docs/guides/own-relay): one binary, and each machine of both organisations enrols at it with a single-use code. That is what the example does. Give each organisation a relay account of its own, since an account holds one organisation: `sudo -u nfltr-relay nfltr relay machines code --data-dir <dir> --name <machine>` without `--account` makes a code whose machine starts a new account, and `--account` puts later machines in it.

## The component's own connection: one fleet, before and after {#demo}

The fleet is a control plane and three edge agents in .NET 8 with gRPC, written twice. It is an example in nfltr's examples, available on request (oss@nfltr.xyz), and an end-to-end test runs both versions in containers and checks every claim below by exit codes.

- **Before**, as such fleets are usually built: the control plane listens on a public TLS port under a DNS name, with a certificate from the fleet's private CA. Agents trust that CA, check the name, keep the connection alive through NATs, and keep one session open: commands go down it, progress and results come up.
- **After**, on nfltr's connect sidecar: every program listens on loopback only. One `nfltr up` beside each program connects out to the relay. The agent's session goes to a local socket, and the control plane can also call one chosen agent by name (`edge-1/execute`), which it could not do before: nothing reaches an agent behind NAT.
- **One agent is at a customer site whose only way out is the site's HTTP proxy**, in both versions. The proxy allows `CONNECT` to a short list of addresses and refuses everything else. That is the most common setup in the guides we read.

What the fleet's machines need, read from the test's runs:

<table>
<thead><tr><th>what the fleet's machines need</th><th>before</th><th>after</th></tr></thead>
<tbody>
<tr><td>listeners reachable from the network (each one an inbound firewall, NAT or ingress rule and a public DNS name)</td><td>1 (the control plane's public TLS port)</td><td>0</td></tr>
<tr><td>a private CA to run, and the certificates it issues and renews</td><td>1 CA, 1 certificate</td><td>none</td></tr>
<tr><td>machines enrolled in your organisation (end-to-end encryption, per service; the root key stays with you)</td><td>0</td><td>4</td></tr>
<tr><td>a machine certificate on every machine (its key made there, mode 0600; renews itself)</td><td>no</td><td>yes</td></tr>
<tr><td>processes on the 4 machines</td><td>4 programs</td><td>4 programs + 4 sidecars</td></tr>
<tr><td>what the proxied site must allow: <code>CONNECT</code> to</td><td>the vendor's own endpoint (<code>controlplane.fleet.example:8443</code>)</td><td>the relay's address (in the test <code>relay:8444</code>; hosted: <code>nfltr.xyz:443</code>)</td></tr>
<tr><td>proxy code in the agent</td><td>a hand-written <code>CONNECT</code> (the gRPC library used neither <code>HTTPS_PROXY</code> nor its handler's proxy setting)</td><td>none: the sidecar reads <code>HTTPS_PROXY</code></td></tr>
<tr><td>the control plane calls one agent by name</td><td>no (refused, checked)</td><td>yes</td></tr>
</tbody>
</table>

```evidence
Title: Evidence: what each machine runs and listens on
Setup: The example's end-to-end test, both versions in containers on one Apple Silicon host with Docker, against a private relay; two runs on November 6, 2026. Listeners were read from each fleet machine's `/proc/net/tcp` and `/proc/net/tcp6` while it ran, sidecars included; the proxy's list and log from the proxy itself.
Numbers: Listeners reachable from the network 1 → 0; private CAs 1 → 0; processes 4 → 4 + 4 sidecars. The proxied agent has no direct route out (checked), its proxy refuses a `CONNECT` to any other address (403, checked), and its traffic went through `CONNECT`s to the listed addresses only.
Reproduce: (a) With the released binaries: the [files at the end](#try) on two machines, the agent's machine with `HTTPS_PROXY` set to your proxy; list listening sockets with `ss -ltn`. (b) Our check: the example's end-to-end test in the examples repository (Docker and openssl).
Limits: The relay is not counted: hosted, it is not yours to run; [your own relay](/docs/guides/own-relay) is one more public endpoint, shared by every fleet of the account. A machine key now sits on every machine. Three agents, not three hundred.
```

## What the customer's network team is asked {#firewall}

Before, each vendor hands each customer its own list: its endpoints, regions and ports, often wildcard domains or IP ranges that change. On nfltr, the list is the same for every customer and every vendor using it: allow outbound `CONNECT` (or plain outbound TCP) to `nfltr.xyz:443`. No inbound rule, at the customer or at the vendor.

- **Through the site's proxy.** `nfltr up` finds the proxy in `HTTPS_PROXY` (with `NO_PROXY`), as most tools do, and sends its credentials when the proxy URL carries them (`http://user:password@proxy:3128`). Both the agent's connection and the sessions it opens go through the proxy.
- **TLS inspection.** A proxy that intercepts TLS breaks any pinned connection, nfltr's included, unless the two names are exempt, which is the same exemption such guides already ask for. With end-to-end encryption on, an intercepting proxy sees only the inner TLS records either way.

## Faults and restarts {#faults}

The application keeps its own deadlines, cancellation and retries; the sidecar does not hide failures. A session the sidecar loses is closed on the local socket, so gRPC sees UNAVAILABLE at once and the application's retry runs.

<table>
<thead><tr><th>fault</th><th>failure the application saw after</th><th>first successful call started after</th></tr></thead>
<tbody>
<tr><td>before: the proxied agent killed mid-command, its session over TLS</td><td>132 to 184 ms</td><td>910 to 1227 ms</td></tr>
<tr><td>after: the proxied agent killed mid-command (its sidecar kept running)</td><td>118 to 252 ms</td><td>642 to 1036 ms</td></tr>
<tr><td>after: an agent and the sidecar it owns killed, called by name</td><td>122 to 139 ms</td><td>779 to 896 ms</td></tr>
</tbody>
</table>

Times are from the kill, with Docker restarting the container. A 1 s deadline on a 5 s command was cancelled on every agent, before and after, on both shapes. Progress updates arrived as the agent sent them: the first 102 to 123 ms after the call for 100 ms of work, before and after.

```evidence
Title: Evidence: restarts, deadlines and network drops
Setup: The fleet's test as above, two runs (restarts: an agent killed mid-command, the control plane retrying every 250 ms; the host was shared with other work). Network drops: our separate comparison of a conventional HTTPS port forward against the sidecar, one Go client and server, the client's network link dropped without a reset for 5, 60 and 180 s.
Numbers: In the table above. After every network drop both versions answered and streamed again within 3 s; neither returned a wrong, duplicated or missing answer or stream item.
Reproduce: (a) With the released binaries: kill the agent's program or its `nfltr up` while a call runs, and time your own retry. (b) Our checks: the example's end-to-end test (examples repository) and the port-forward comparison (nfltr's repository).
Limits: One host, no real network distance. A single relay in both tests, so a relay restart is an outage until it is back.
```

## Migration effort {#migration}

The protocol and the business logic did not change. A channel's target became a local endpoint of the sidecar, the listeners moved to loopback, and the TLS client code went:

<table>
<thead><tr><th></th><th>files</th><th>code lines added / removed</th></tr></thead>
<tbody>
<tr><td>application code, the migration</td><td>4</td><td>+52 / −73</td></tr>
<tr><td>application code, new and optional: call an agent by name, an agent that owns its sidecar</td><td>4</td><td>+158 / −0</td></tr>
<tr><td>configuration</td><td>4</td><td>+27 / −19</td></tr>
</tbody>
</table>

Code lines exclude comments and blank lines. The removed lines are the TLS client: trust of the private CA, the server-name check, keepalives, the connect timeout and the proxy's `CONNECT`. The protocol and the business logic are untouched; the test applies the patch to the before tree, builds the after fleet from the result and checks that every command's outcome, progress and output are the same.

```evidence
Title: Evidence: the size of the migration
Setup: The example's `migration.patch`, counted by its report script; two runs of the test on November 6, 2026 applied it and built the after fleet from the result.
Numbers: As in the table. Unchanged: the protocol definition, the business logic and both project files.
Reproduce: (a) The example's `migration.patch` in the examples repository. (b) Our check: the example's end-to-end test there.
Limits: One small fleet in one language, written for this comparison. A real codebase with TLS and proxy options in several places will have a larger diff.
```

Rollout can be per agent: both paths run side by side, configuration picks one, and setting the old value back rolls an agent back. A call on an open session cost 0.06 to 0.21 ms more at the median on one host (two sidecars and the relay, end-to-end encryption on, against the direct TLS connection); on a real network each hop adds its round trip to the relay.

## The relay never sees your traffic {#e2ee}

With `e2ee: true` on a service, the two sidecars run TLS 1.3 inside the session between machine certificates your own organisation issued: you make it once with `nfltr org init`, each machine joins with a single-use code (`nfltr machines add <name>` on a machine of the organisation, then `nfltr join` on the new one), and the organisation's access rules, signed by your root, say which machines may open each service (`nfltr access allow edges controlplane/fleet`, `nfltr access allow control edge-1/execute`); the [organisations guide](/docs/guides/organisations) covers it step by step. The root key stays with you; the relay holds none. The test checks that a machine no rule admits is refused (`nfltr pipe` exits 10, nothing delivered) and that a plain open of an encrypted service is refused (exit 4).

The relay still sees which agent talks to which service, when, and how many bytes, and it can refuse or cut a session. It cannot read or change what is inside.

## Where nfltr is not a fit {#not-a-fit}

- **Your component only sends data out, and that works.** If nothing ever has to reach the component, and your telemetry already flows out through the customer's proxy, nfltr replaces a working path and adds a hop. A latency-sensitive data plane, such as DNS answered on site, should not go through a relay at all.
- **Per-customer isolation is enforced by the relay only per account.** The relay authenticates the machine, and authorises per account and by access rules: a machine on one customer's appliance reaches every service of its account the organisation's access rules allow it. Keep your application's own per-component credential and check it, or use one account per customer.
- **A machine name reaches one machine.** `edge-1/execute` reaches exactly one machine. A service several machines run is a group service, `<group>/<service>` (`publish: <group>` on each); the relay picks an online instance for each session ([organisations guide](/docs/guides/organisations#services)).
- **UDP through the relay is UDP over a stream.** The sidecar carries datagrams too (a `udp:` service and a `udp:` listen, one flow per source address), but through the relay they ride one ordered session: none is lost on the way, and a packet lost on a hop delays the datagrams behind it. A protocol that needs UDP's timing, such as voice or real-time media, needs the direct path between the two machines (`direct: true`), which exists only when both networks let it through.
- **The relay is on the path.** Its availability is now part of yours; with your own relay it is yours to run.
- **One organisation per relay account, on one relay.** The relay keeps one organisation per account, and `nfltr org init` refuses a second in an account, since the relay could never enforce its revokes: your organisation and the customer's each have their own relay account, and a grant between them crosses the two accounts on one relay ([organisations guide](/docs/guides/organisations#limits)).
- **A record of what was done in a session.** The customer's record is of sessions: who, when, which service, under which grant, how much, how it ended. What was typed or changed inside one is for the service itself to log.
- **Air-gapped sites.** Without any outbound path, no relay helps.

## Is it for you? {#fit}

**Fits if** your component sits behind customers' NATs and proxies, and your cloud or your support engineers need to reach one component by name, on terms the customer sets and can end, or you are about to build that path and the client-side connection code in more than one language.

**Not for** a component that only sends data out over a path that already works, a latency-critical data plane, or sites with no outbound connection.

## Try it {#try}

On the vendor's side, the control plane publishes its service and maps each agent's:

```yaml
# controlplane.yaml: nfltr up -c controlplane.yaml   (machine enrolled once: nfltr machines add controlplane, then nfltr join)
agent: controlplane
services:
  fleet: { tcp: 5000, e2ee: true }
connect:
  edge-1: { target: edge-1/execute, listen: "127.0.0.1:7001" }
```

At the customer's site, beside your component:

```yaml
# edge-1.yaml: HTTPS_PROXY=http://proxy.customer.example:3128 nfltr up -c edge-1.yaml
agent: edge-1
services:
  execute: { tcp: 50051, e2ee: true }
connect:
  fleet: { target: controlplane/fleet, listen: "unix:/run/nfltr/fleet.sock" }
```

If the customer runs Kubernetes, one pod shares one service of the cluster: [Reach a service in a Kubernetes cluster](/docs/guides/kubernetes). It joins the customer's organisation, and your engineer asks for access as [above](#visit).

Your component then talks to `unix:/run/nfltr/fleet.sock` instead of a host on the network, and your control plane calls `127.0.0.1:7001` to reach `edge-1`. [Services and remote clients](https://blog.nfltr.xyz/services-and-remote-clients) and [the migration story](https://blog.nfltr.xyz/connect-sidecar-migration) have the details: status, metrics, who runs the sidecar, and a gradual rollout.
